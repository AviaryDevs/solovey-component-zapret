//go:build linux

package engineexec

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEngineInputsRejectUnownedListPathsBeforeLaunch(t *testing.T) {
	for _, name := range []string{t.TempDir(), zapretListDirPrefix + strings.Repeat("A", 64), zapretListDirPrefix + strings.Repeat("a", 63) + "/"} {
		if err := CheckInputs(t.Context(), "/not-an-engine-root", Inputs{ListDir: name, ListFiles: []string{"example.invalid\n"}}); !errors.Is(err, ErrListStage) {
			t.Fatalf("unowned list path was not rejected before execution: %v", err)
		}
	}
}

func TestPinnedEngineHasLifetimeABI(t *testing.T) {
	root := os.Getenv("SOLOVEY_TEST_ENGINE_ROOT")
	if root == "" {
		t.Skip("needs the pinned engine executable")
	}
	image, err := os.ReadFile(filepath.Join(root, "nfqws2"))
	if err != nil {
		t.Fatal(err)
	}
	if !HasLifetimeABI(image) {
		t.Fatal("pinned executable lacks the required lifetime note")
	}
	legacy := bytes.Replace(image, []byte(".note.solovey.lifetime\x00"), []byte(".note.solovey.lifetim_\x00"), 1)
	if bytes.Equal(legacy, image) || HasLifetimeABI(legacy) || HasLifetimeABI(nil) {
		t.Fatal("invalid or legacy lifetime ABI was accepted")
	}
}
