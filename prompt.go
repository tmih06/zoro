package zoro

// Root-agent system prompt for pentest mode — Go port of omp-strix
// src/prompt.ts. Skills ship as embedded data files (skills/) and are
// inlined / cataloged by category, exactly as in the TS original.

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Asset directories live under assets/ (not skills/agents/themes at the
// module root) so ompig-slim's package detection does not mistake this Go
// extension module for a Pi package root.
//
//go:embed assets/skills
var skillsFS embed.FS

//go:embed assets/prompt_template.txt
var promptTemplate string

//go:embed assets/agents
var agentsFS embed.FS

//go:embed assets/themes/pentest-red.json
var pentestTheme []byte

// internalCategories are auto-inlined, never user-selectable.
var internalCategories = map[string]bool{
	"scan_modes": true, "coordination": true, "analysis": true,
}

// SkillMeta is one skill file's catalog entry.
type SkillMeta struct {
	Category    string
	Name        string // filename stem (canonical, underscore style)
	Description string
	Path        string // embed path
}

var frontmatterRe = regexp.MustCompile(`(?s)^---\s*\n(.*?)\n---\s*\n`)
var frontmatterKVRe = regexp.MustCompile(`^(\w[\w-]*)\s*:\s*(.*)$`)

func parseFrontmatter(content string) (name, description string) {
	m := frontmatterRe.FindStringSubmatch(content)
	if m == nil {
		return "", ""
	}
	for _, line := range strings.Split(m[1], "\n") {
		kv := frontmatterKVRe.FindStringSubmatch(line)
		if kv == nil {
			continue
		}
		switch kv[1] {
		case "name":
			name = strings.TrimSpace(kv[2])
		case "description":
			description = strings.TrimSpace(kv[2])
		}
	}
	return name, description
}

func stripFrontmatter(content string) string {
	loc := frontmatterRe.FindStringIndex(content)
	if loc == nil {
		return content
	}
	return strings.TrimLeft(content[loc[1]:], "\n")
}

// ListSkills returns every embedded skill, keyed by filename stem.
func ListSkills() []SkillMeta {
	var out []SkillMeta
	_ = fs.WalkDir(skillsFS, "assets/skills", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		base := path.Base(p)
		if !strings.HasSuffix(base, ".md") || base == "README.md" || strings.HasPrefix(base, "__") {
			return nil
		}
		data, err := skillsFS.ReadFile(p)
		if err != nil {
			return nil
		}
		_, desc := parseFrontmatter(string(data))
		out = append(out, SkillMeta{
			Category:    path.Base(path.Dir(p)),
			Name:        strings.TrimSuffix(base, ".md"),
			Description: desc,
			Path:        p,
		})
		return nil
	})
	return out
}

// LoadSkillBody resolves a skill name (bare or category/name) to its body.
// Hyphenated requests ("sql-injection") are tolerated.
func LoadSkillBody(name string) (string, bool) {
	wanted := ""
	bare := name
	if strings.Contains(name, "/") {
		wanted = name
		bare = name[strings.LastIndex(name, "/")+1:]
	}
	normalized := strings.ReplaceAll(bare, "-", "_")
	for _, sk := range ListSkills() {
		if wanted != "" && sk.Category+"/"+sk.Name == wanted {
			data, err := skillsFS.ReadFile(sk.Path)
			if err == nil {
				return stripFrontmatter(string(data)), true
			}
		}
		if wanted == "" && (sk.Name == bare || sk.Name == normalized) {
			data, err := skillsFS.ReadFile(sk.Path)
			if err == nil {
				return stripFrontmatter(string(data)), true
			}
		}
	}
	return "", false
}

func skillBody(category, name string) string {
	data, err := skillsFS.ReadFile("assets/skills/" + category + "/" + name + ".md")
	if err != nil {
		return ""
	}
	return stripFrontmatter(string(data))
}

// PromptOptions mirrors the TS PromptOptions.
type PromptOptions struct {
	Target       string
	ScanMode     string
	IsWhitebox   bool
	IsDiffScoped bool
}

func internalSkills(opts PromptOptions) [][2]string {
	mode := opts.ScanMode
	if mode == "" {
		mode = "standard"
	}
	ordered := [][2]string{
		{"scan_modes", mode},
		{"coordination", "root_agent"},
	}
	if opts.IsWhitebox {
		ordered = append(ordered, [2]string{"coordination", "source_aware_whitebox"})
	}
	if opts.IsDiffScoped {
		ordered = append(ordered, [2]string{"scan_modes", "diff"})
	}
	ordered = append(ordered,
		[2]string{"analysis", "counterevidence"},
		[2]string{"analysis", "severity_calibration"},
		[2]string{"analysis", "fix_verification"},
		[2]string{"analysis", "source_aware_discovery"},
	)
	var out [][2]string
	seen := map[string]bool{}
	for _, pair := range ordered {
		cat, name := pair[0], pair[1]
		if seen[name] {
			continue
		}
		body := skillBody(cat, name)
		if body == "" {
			continue
		}
		seen[name] = true
		out = append(out, [2]string{name, body})
	}
	return out
}

func availableSkillsCatalog() string {
	byCat := map[string][]SkillMeta{}
	for _, sk := range ListSkills() {
		if internalCategories[sk.Category] {
			continue
		}
		byCat[sk.Category] = append(byCat[sk.Category], sk)
	}
	cats := make([]string, 0, len(byCat))
	for c := range byCat {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	var lines []string
	for _, c := range cats {
		skills := byCat[c]
		sort.Slice(skills, func(i, j int) bool { return skills[i].Name < skills[j].Name })
		for _, sk := range skills {
			line := "- " + c + "/" + sk.Name
			if sk.Description != "" {
				line += ": " + sk.Description
			}
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// BuildSystemPrompt renders the pentest root-agent prompt.
func BuildSystemPrompt(opts PromptOptions) string {
	var specialized strings.Builder
	for _, s := range internalSkills(opts) {
		fmt.Fprintf(&specialized, "<%s>\n%s\n</%s>\n", s[0], s[1], s[0])
	}
	targets := "- (the operator names the target(s) and depth in conversation — treat the first concrete target they give as authoritative)"
	if strings.TrimSpace(opts.Target) != "" {
		var lines []string
		for _, t := range strings.Split(opts.Target, "\n") {
			if t = strings.TrimSpace(t); t != "" {
				lines = append(lines, "- "+t)
			}
		}
		if len(lines) > 0 {
			targets = strings.Join(lines, "\n")
		}
	}
	out := promptTemplate
	out = strings.Replace(out, "__ZORO_SPECIALIZED__", strings.TrimSuffix(specialized.String(), "\n"), 1)
	out = strings.Replace(out, "__ZORO_CATALOG__", availableSkillsCatalog(), 1)
	out = strings.Replace(out, "__ZORO_TARGETS__", targets, 1)
	return out
}
