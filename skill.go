package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed plugin/skills/agy-lan/SKILL.md
var embeddedSkillMD []byte

// syncPluginSkill keeps <pluginDir>/skills/agy-lan/SKILL.md in sync with the running binary
// whenever the plugin is installed (plugin.json exists).
func syncPluginSkill(pluginDir string) error {
	if strings.TrimSpace(pluginDir) == "" || len(embeddedSkillMD) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "plugin.json")); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	dst := filepath.Join(pluginDir, "skills", "agy-lan", "SKILL.md")
	if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, embeddedSkillMD) {
		return nil
	}
	return writeFileAtomic(dst, embeddedSkillMD, 0o644)
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func runSkillCLI(args []string) {
	outPath := ""
	for i := 0; i < len(args); i++ {
		if (args[i] == "-o" || args[i] == "--output") && i+1 < len(args) {
			outPath = args[i+1]
			i++
		}
	}
	if outPath != "" {
		if err := writeFileAtomic(outPath, embeddedSkillMD, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "写入 SKILL.md 失败: %v\n", err)
			os.Exit(1)
		}
		return
	}
	_, _ = os.Stdout.Write(embeddedSkillMD)
}
