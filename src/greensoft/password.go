package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ResolvePassphrase obtains the master passphrase in headless-friendly priority order:
// 1. --key-stdin
// 2. --key-file
// 3. HUB_KEY environment variable
// 4. Interactive terminal prompt (echo disabled on Unix/Linux)
func ResolvePassphrase(keyFile string, keyStdin bool) (string, error) {
	if keyStdin {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("read passphrase from stdin: %w", err)
		}
		pass := strings.TrimRight(string(raw), "\r\n")
		if pass == "" {
			return "", errors.New("empty passphrase from stdin")
		}
		return pass, nil
	}

	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("read key file: %w", err)
		}
		pass := strings.TrimRight(string(raw), "\r\n")
		if pass == "" {
			return "", errors.New("empty passphrase in key file")
		}
		return pass, nil
	}

	if env := os.Getenv("HUB_KEY"); env != "" {
		return env, nil
	}

	return promptPassphrase("Enter master passphrase: ")
}

func promptPassphrase(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	defer fmt.Fprintln(os.Stderr)

	if runtime.GOOS != "windows" {
		if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
			defer tty.Close()
			_ = setEcho(tty, false)
			defer func() { _ = setEcho(tty, true) }()

			reader := bufio.NewReader(tty)
			line, err := reader.ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			pass := strings.TrimRight(line, "\r\n")
			if pass == "" {
				return "", errors.New("passphrase cannot be empty")
			}
			return pass, nil
		}
	}

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	pass := strings.TrimRight(line, "\r\n")
	if pass == "" {
		return "", errors.New("passphrase cannot be empty")
	}
	return pass, nil
}

func setEcho(tty *os.File, enable bool) error {
	arg := "-echo"
	if enable {
		arg = "echo"
	}
	cmd := exec.Command("stty", arg)
	cmd.Stdin = tty
	return cmd.Run()
}
