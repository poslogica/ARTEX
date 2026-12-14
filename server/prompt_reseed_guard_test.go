package server

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// TestPromptUnchangedByHash pins the guard that keeps a reseed from overwriting a
// prompt the operator edited: only the exact previous code default matches.
func TestPromptUnchangedByHash(t *testing.T) {
	body := "You are the planner."
	sum := sha256.Sum256([]byte(body))
	prev := hex.EncodeToString(sum[:])

	if !promptUnchangedByHash(body, prev) {
		t.Fatal("the exact previous body was not recognised")
	}
	if promptUnchangedByHash(body+" and one operator edit", prev) {
		t.Fatal("an edited body matched the previous default")
	}
	if promptUnchangedByHash(body, "") {
		t.Fatal("an empty previous hash matched")
	}
}
