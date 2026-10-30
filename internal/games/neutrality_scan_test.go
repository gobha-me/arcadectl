// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package games_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)
var acronymBoundary = regexp.MustCompile(`([A-Z])([A-Z][a-z])`)
var referencePort = regexp.MustCompile(`\b(34197|27015|26900|26901|26902|26903|8081)\b`)

func adapterVocabulary(value string) bool {
	lower := strings.ToLower(value)
	compact := strings.NewReplacer("-", "", "_", "", " ", "", "/", "", ".", "").Replace(lower)
	for _, gameID := range []string{"factorio", "sevendays", "sevendaystodie", "7daystodie", "7dtd", "conformanceecho", "steamcmd"} {
		if strings.Contains(compact, gameID) {
			return true
		}
	}
	words := acronymBoundary.ReplaceAllString(value, "$1 $2")
	words = camelBoundary.ReplaceAllString(words, "$1 $2")
	for _, word := range strings.FieldsFunc(strings.ToLower(words), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if word == "rcon" {
			return true
		}
	}
	return referencePort.MatchString(value)
}

// Scan identifiers, decoded literals and comments, rather than matching rcon
// inside unrelated identifiers such as strconv or OperationServerConfigure.
func gameAssumptions(source []byte) (bool, error) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "scan.go", source, parser.ParseComments)
	if err != nil {
		return false, err
	}
	found := false
	// Detached comments are present in File.Comments but are not necessarily
	// visited as syntax-node children (for example after the package clause).
	for _, group := range parsed.Comments {
		for _, comment := range group.List {
			found = found || adapterVocabulary(comment.Text)
		}
	}
	ast.Inspect(parsed, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.Ident:
			found = found || adapterVocabulary(node.Name)
		case *ast.BasicLit:
			switch node.Kind {
			case token.STRING:
				value, err := strconv.Unquote(node.Value)
				found = found || (err == nil && adapterVocabulary(value))
			case token.INT:
				value, err := strconv.ParseInt(strings.ReplaceAll(node.Value, "_", ""), 0, 64)
				if err == nil {
					found = found || referencePort.MatchString(strconv.FormatInt(value, 10))
				}
			}
		case *ast.Comment:
			found = found || adapterVocabulary(node.Text)
		}
		return !found
	})
	return found, nil
}

func TestPlatformAndControllerContainNoGameAssumptions(t *testing.T) {
	t.Parallel()
	count := 0
	for _, root := range []string{"../platform", "../controller"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			count++
			found, err := gameAssumptions(source)
			if err != nil {
				return err
			}
			if found {
				t.Errorf("game-specific production assumption in %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if count < 10 {
		t.Fatalf("production scan inspected only %d files", count)
	}
}

func TestGameScanDetectsLiteralIdentifierAndBranchAssumptions(t *testing.T) {
	t.Parallel()
	unsafe := []string{
		`package core; const game="factorio"`,
		`package core; const image="ghcr.io/team/arcadectl-sevendaystodie"`,
		`package core; const root="/srv/sevendays"`,
		`package core; const root="/app/.local/share/7DaysToDie"`,
		`package core; var sevenDaysToDieReady bool`,
		`package core; var legacyRCONPort int`,
		`package core; const port=26900`,
		`package core; const port=0x6914`,
		`package core; const port=26_900`,
		`package core; const address="127.0.0.1:8081"`,
		`package core; func selectGame(game string){switch game{case "seven-days-to-die":}}`,
		`package core; const escaped="\x66actorio"`,
		`package core; // Factorio save special case`,
	}
	for _, source := range unsafe {
		found, err := gameAssumptions([]byte(source))
		if err != nil || !found {
			t.Fatalf("unsafe source undetected: %q err=%v", source, err)
		}
	}
	safe := []string{
		`package core; import "strconv"; var _=strconv.Itoa`,
		`package core; const OperationServerConfigure="server.configure"`,
		`package core; const retryMilliseconds=269001`,
		`package core; func selectContract(mode string){switch mode{case "PrivateExec":}}`,
	}
	for _, source := range safe {
		found, err := gameAssumptions([]byte(source))
		if err != nil || found {
			t.Fatalf("generic source rejected: %q err=%v", source, err)
		}
	}
	if _, err := gameAssumptions([]byte("not Go source")); err == nil {
		t.Fatal("invalid scan source silently accepted")
	}
}
