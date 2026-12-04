package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/trustedrouter/staple"
	"github.com/peterbourgon/ff/v4"
)

const stapleUsage = "teep verify-staple --key-id PIN --nonce NONCE --model MODEL --provider tinfoil|chutes --request FILE --response FILE [--receipt FILE]"

func stapleCommand(flags *ff.FlagSet) *ff.Command {
	pin := flags.StringLong("key-id", "", "independently authenticated gateway receipt key ID")
	nonce := flags.StringLong("nonce", "", "fresh nonce you sent (not the echoed nonce)")
	model := flags.StringLong("model", "", "expected exact model")
	provider := flags.StringLong("provider", "", "expected upstream provider")
	req := flags.StringLong("request", "", "file containing the exact request body")
	resp := flags.StringLong("response", "", "file containing the exact response body or SSE stream")
	header := flags.StringLong("receipt", "", "file containing the compact JSON-response receipt; omit for SSE")
	return &ff.Command{Name: "verify-staple", Usage: stapleUsage, ShortHelp: "Verify a TrustedRouter exchange and the attached provider hardware evidence", Flags: flags, Exec: func(ctx context.Context, args []string) error {
		if len(args) != 0 || *pin == "" || *nonce == "" || *model == "" || (*provider != "tinfoil" && *provider != "chutes") || *req == "" || *resp == "" {
			return errors.New(stapleUsage)
		}
		request, err := readStapleFile(*req)
		if err != nil {
			return err
		}
		response, err := readStapleFile(*resp)
		if err != nil {
			return err
		}
		var receipt string
		if *header != "" {
			b, err := readStapleFile(*header)
			if err != nil {
				return err
			}
			receipt = strings.TrimSpace(string(b))
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		client := config.NewAttestationClient(false)
		defer client.CloseIdleConnections()
		result, err := staple.Verify(ctx, staple.Expect{KeyID: *pin, Nonce: *nonce, Provider: *provider, Model: *model}, request, response, receipt, client)
		if err != nil {
			return err
		}
		fmt.Println(result)
		fmt.Println("The pinned gateway signed the exchange. The provider did not sign the prompt or output; no client-to-model E2EE is established.")
		return nil
	}}
}

func readStapleFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, staple.MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > staple.MaxBody {
		return nil, errors.New("staple input exceeds 16 MiB")
	}
	return b, nil
}
