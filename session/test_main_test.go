package session

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	DisableLatency = true
	os.Exit(m.Run())
}
