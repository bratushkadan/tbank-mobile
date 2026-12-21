package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	bank "github.com/bratushkadan/tbank-mobile"
)

func TestNoInteractiveLoginForMissingSession(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "session")
	exchange := func(context.Context, *bank.Credentials) (bank.Credentials, error) {
		t.Fatal("unexpected interactive login")
		return bank.Credentials{}, nil
	}
	err := runCommand(context.Background(), []string{"operations", "--check"}, dir, exchange)
	if !errors.Is(err, bank.ErrLogin) {
		t.Fatalf("expected NEED_LOGIN, got %v", err)
	}
}

func TestOperationRange(t *testing.T) {
	now := time.Date(2026, 12, 20, 22, 0, 0, 0, time.UTC)
	defaults, err := parseOperations(nil, now)
	if err != nil || defaults.limit != 20 || !defaults.start.Equal(time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)) || !defaults.end.Equal(now) {
		t.Fatal(defaults, err)
	}
	opts, err := parseOperations([]string{"--start-ms", "1700000000000", "--end-ms", "1700000000123", "--all", "--account", "123"}, now)
	if err != nil || opts.limit != 0 || opts.account != "123" || opts.start.UnixMilli() != 1700000000000 || opts.end.UnixMilli() != 1700000000123 {
		t.Fatal(opts, err)
	}
	for _, args := range [][]string{{"--end-ms", "1"}, {"--start-ms", "2", "--end-ms", "1"}, {"--days", "1", "--start-ms", "1"}, {"--limit", "1", "--all"}} {
		if _, err := parseOperations(args, now); err == nil {
			t.Fatal(args)
		}
	}
}
