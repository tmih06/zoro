package tools

// Specialist delegation bridge. v0.3.3 new_subagent roles cannot carry the
// agent-file ext:zoro/... selectors that keep a child's zoro loadout narrow,
// so zoro uses ompig-slim's native cross-extension subagent RPC for typed
// specialists. The runtime, session records, steering, and child execution are
// still ompig-slim's; this tool only correlates the asynchronous spawn and
// completion events.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/prompt"
)

func rpcRequestID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return "zoro-" + hex.EncodeToString(raw[:])
	}
	return fmt.Sprintf("zoro-%d", time.Now().UnixNano())
}

func eventMap(data any) map[string]any {
	m, _ := data.(map[string]any)
	return m
}

func specialistAgentTypes() []string {
	return prompt.SpecialistNames()
}

func validSpecialistType(name string) bool {
	for _, agentType := range specialistAgentTypes() {
		if name == agentType {
			return true
		}
	}
	return false
}

func runSpecialistRPC(ctx sdk.Context, agentType, task, description string) string {
	c := bindCall(ctx, map[string]any{})
	if c.scan == nil {
		return c.Fail("No active scan. Activate pentest mode first.")
	}
	if !validSpecialistType(agentType) {
		return c.Fail("agent_type must be one of: " + strings.Join(specialistAgentTypes(), ", "))
	}
	if strings.TrimSpace(task) == "" {
		return c.Fail("prompt is required")
	}
	if description == "" {
		description = agentType
	}

	bus := ctx.Events()
	type terminal struct {
		id   string
		data map[string]any
	}
	terminalEvents := make(chan terminal, 8)
	subscribeTerminal := func(channel, status string) (func(), error) {
		return bus.On(channel, func(_ sdk.Context, data any) error {
			payload := eventMap(data)
			id, _ := payload["id"].(string)
			if id != "" {
				payload["rpc_event_status"] = status
				select {
				case terminalEvents <- terminal{id: id, data: payload}:
				default:
				}
			}
			return nil
		})
	}
	unsubCompleted, err := subscribeTerminal("subagents:completed", "completed")
	if err != nil {
		return c.Fail("subscribe subagent completion: " + err.Error())
	}
	defer unsubCompleted()
	unsubFailed, err := subscribeTerminal("subagents:failed", "failed")
	if err != nil {
		return c.Fail("subscribe subagent failure: " + err.Error())
	}
	defer unsubFailed()

	requestID := rpcRequestID()
	replies := make(chan map[string]any, 1)
	unsubReply, err := bus.On("subagents:rpc:spawn:reply:"+requestID, func(_ sdk.Context, data any) error {
		select {
		case replies <- eventMap(data):
		default:
		}
		return nil
	})
	if err != nil {
		return c.Fail("subscribe subagent spawn reply: " + err.Error())
	}
	defer unsubReply()

	emit := map[string]any{
		"requestId": requestID,
		"type":      agentType,
		"prompt":    task,
		"options": map[string]any{
			"description":       description,
			"run_in_background": true,
		},
	}
	if err := bus.Emit("subagents:rpc:spawn", emit); err != nil {
		return c.Fail("spawn specialist RPC: " + err.Error())
	}

	var agentID string
	spawnTimer := time.NewTimer(10 * time.Second)
	defer spawnTimer.Stop()
	for agentID == "" {
		select {
		case <-ctx.Done():
			return c.Fail("specialist spawn cancelled")
		case <-spawnTimer.C:
			return c.Fail("timed out waiting for specialist spawn reply")
		case reply := <-replies:
			if success, _ := reply["success"].(bool); !success {
				if message, _ := reply["error"].(string); message != "" {
					return c.Fail("specialist spawn failed: " + message)
				}
				return c.Fail("specialist spawn failed")
			}
			data := eventMap(reply["data"])
			agentID, _ = data["id"].(string)
			if agentID == "" {
				return c.Fail("specialist spawn reply did not include an agent id")
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return c.Fail("specialist wait cancelled; agent_id " + agentID)
		case event := <-terminalEvents:
			if event.id != agentID {
				continue
			}
			payload := event.data
			status, _ := payload["status"].(string)
			if status == "" {
				status, _ = payload["rpc_event_status"].(string)
			}
			return c.OK(map[string]any{
				"agent_id":  agentID,
				"status":    status,
				"outcome":   payload["outcome"],
				"result":    payload["result"],
				"error":     payload["error"],
				"tool_uses": payload["toolUses"],
				"usage":     payload["usage"],
			})
		}
	}
}

func registerSpecialistRunner(e *sdk.Extension) {
	schema := objSchema(map[string]any{
		"agent_type":  enumProp("Specialist agent type.", specialistAgentTypes()...),
		"prompt":      sProp("Concrete specialist task, including target, evidence, and expected handoff."),
		"description": sProp("Short task description shown in ompig-slim's subagent UI."),
	}, "agent_type", "prompt")
	e.RegisterTool(sdk.ToolDefinition{
		Name: "run_specialist", Label: "Run Specialist",
		Description: `Run one zoro pentest specialist as a typed ompig-slim subagent and wait for its exact result.

This exists because v0.3.3 new_subagent roles cannot carry agent-file ext:zoro tool selectors. Use this for specialist delegation so the child starts with only that agent type's zoro tools. In codemode, independent specialists can run in parallel with Promise.all; each branch returns one compact result.`,
		Parameters: schema,
		Exposure:   sdk.ToolExposureDeferred,
		Namespace:  zoroNamespace,
		Execute: func(ctx sdk.Context, params map[string]any) (any, error) {
			return runSpecialistRPC(ctx, paramsStr(params, "agent_type"), paramsStr(params, "prompt"), paramsStr(params, "description")), nil
		},
	})
}

func paramsStr(params map[string]any, key string) string {
	value, _ := params[key].(string)
	return strings.TrimSpace(value)
}
