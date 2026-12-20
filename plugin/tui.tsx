/** @jsxImportSource @opentui/solid */
import { Plugin } from "@opencode/plugin/tui"

// The zoro extension's behavior lives in the server part (index.js). This TUI
// part is required by OpenCode Native and customizes the home footer version
// readout with the `-zoro` tag while keeping the MCP status indicator.
export default Plugin.define({
  id: "zoro.tui",
  setup(context) {
    const mcpStatus = () => {
      let servers = []
      try {
        servers = context.data?.location?.mcp?.server?.list?.(context.location) ?? []
      } catch {
        servers = []
      }
      if (!servers.length) return null
      const failed = servers.filter((item) => item.status?.status === "failed").length
      const connected = servers.filter((item) => item.status?.status === "connected").length
      return failed > 0
        ? <text fg={context.theme.text.feedback.error.base}>⊙ {failed} MCP failed</text>
        : <text fg={context.theme.text.muted}>⊙ {connected} MCP</text>
    }
    context.ui.slot({
      replace: "home.footer",
      render: () => (
        <box width="100%" paddingLeft={2} paddingRight={2} flexDirection="row" gap={2} flexShrink={0}>
          {mcpStatus()}
          <box flexGrow={1} />
          <text fg={context.theme.text.muted}>
            {context.app.version}
            <span style={{ fg: context.theme.text.feedback.error.base }}>-zoro</span>
          </text>
        </box>
      ),
    })
  },
})
