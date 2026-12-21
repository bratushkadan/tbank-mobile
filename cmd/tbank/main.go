package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/term"

	bank "github.com/bratushkadan/tbank-mobile"
)

func prompt(kind string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("AUTH_TERMINAL_REQUIRED")
	}
	labels := map[string]string{"phone": "Телефон (+79991234567)", "otp": "Код из СМС", "totp": "Текущий TOTP из приложения-аутентификатора", "password": "Пароль Т-Банка"}
	fmt.Fprintf(os.Stderr, "%s (ввод скрыт): ", labels[kind])
	value, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", errors.New("AUTH_INPUT_ERROR")
	}
	defer clear(value)
	return string(value), nil
}

const usage = "tbank login | accounts | operations [-days 7 | -start-ms MS [-end-ms MS]] [-limit 20 | -all] [-account ID] [-check]"

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	impl, err := bank.NewImpl(bank.RootPEM, prompt)
	if err != nil {
		return bank.ErrCache
	}
	defer impl.Close()
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return runCommand(ctx, args, filepath.Join(home, ".local/share/tbank-mobile"), impl.Exchange)
}

func runCommand(ctx context.Context, args []string, dir string, exchange bank.Exchange) error {
	cache := bank.Cache{Dir: dir, Exchange: exchange}
	if args[0] == "login" && len(args) == 1 {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("AUTH_TERMINAL_REQUIRED")
		}
		if err := cache.Login(ctx); err != nil {
			return err
		}
		fmt.Println("LOGIN_OK")
		return nil
	}
	client, err := bank.New(cache.Source, bank.RootPEM)
	if err != nil {
		return err
	}
	defer client.Close()
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if args[0] == "accounts" && len(args) == 1 {
		accounts, err := client.Accounts(ctx, false)
		if err != nil {
			return err
		}
		return out.Encode(accounts)
	}
	if args[0] != "operations" {
		return errors.New(usage)
	}
	opts, err := parseOperations(args[1:], time.Now())
	if err != nil {
		return err
	}
	ids := []string{opts.account}
	if opts.account == "" {
		ids = nil
		accounts, err := client.Accounts(ctx, false)
		if err != nil {
			return err
		}
		for _, a := range accounts {
			if !a.Hidden && (a.Type == "Current" || a.Type == "CreditCard" || a.Type == "Saving") {
				ids = append(ids, a.ID)
			}
		}
	}
	if len(ids) == 0 {
		return errors.New("NO_ACCOUNTS")
	}
	all := []bank.Operation{}
	for _, id := range ids {
		ops, err := client.Operations(ctx, id, opts.start, opts.end)
		if err != nil {
			return err
		}
		all = append(all, ops...)
	}
	if opts.check {
		fmt.Println("CHECK_OK")
		return nil
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time.Milliseconds > all[j].Time.Milliseconds })
	if opts.limit > 0 {
		all = all[:min(opts.limit, len(all))]
	}
	return out.Encode(all)
}
func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type options struct {
	start, end time.Time
	limit      int
	account    string
	check      bool
}

func parseOperations(args []string, now time.Time) (options, error) {
	flags := flag.NewFlagSet("operations", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	days := flags.Int("days", 7, "")
	limit := flags.Int("limit", 20, "")
	startMS := flags.Int64("start-ms", 0, "")
	endMS := flags.Int64("end-ms", 0, "")
	unlimited := flags.Bool("all", false, "")
	id := flags.String("account", "", "")
	check := flags.Bool("check", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *days < 1 || *days > 3650 || *limit < 1 {
		return options{}, errors.New(usage)
	}

	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *unlimited {
		if set["limit"] {
			return options{}, errors.New(usage)
		}
		*limit = 0
	}
	end := now.In(time.FixedZone("MSK", 3*3600))
	start := time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, end.Location()).AddDate(0, 0, 1-*days)
	if set["start-ms"] || set["end-ms"] {
		if set["days"] || *startMS <= 0 {
			return options{}, errors.New(usage)
		}
		start = time.UnixMilli(*startMS)
		if set["end-ms"] {
			end = time.UnixMilli(*endMS)
		}
		if end.Before(start) || end.Year() > 9999 {
			return options{}, errors.New(usage)
		}
	}
	return options{start, end, *limit, *id, *check}, nil
}
