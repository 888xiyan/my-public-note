package main

import (
	"flag"
	"fmt"
	"os"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "lock":
		err = cmdLock(args)
	case "unlock":
		err = cmdUnlock(args)
	case "cat":
		err = cmdCat(args)
	case "enc":
		err = cmdEnc(args)
	case "dec":
		err = cmdDec(args)
	case "dedup":
		err = cmdDedup(args)
	case "version", "-v", "--version":
		fmt.Printf("hub v%s (HUB1: PBKDF2-SHA256/%d + AES-256-GCM)\n", version, PBKDF2Iter)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`hub - Portable zero-knowledge personal hub CLI (Headless Linux / Win / Mac)

Usage:
  hub <command> [flags]

Commands:
  lock      Incrementally encrypt workspace/ into vault/ (skips unchanged files; -armor writes .enc.b64 text)
  unlock    Decrypt vault/*.enc and *.enc.b64 into workspace/
  cat       Decrypt a single .enc/.enc.b64 file directly to stdout (no disk trace)
  enc       Encrypt a single file
  dec       Decrypt a single file
  dedup     Deduplicate markdown task/note lines or detect duplicate vault files
  version   Show version and crypto parameters

Passphrase options (for headless/scripted use):
  HUB_KEY=...         Environment variable
  --key-file <path>   Read passphrase from file
  --key-stdin         Read passphrase from stdin
`)
}

func addKeyFlags(fs *flag.FlagSet) (*string, *bool) {
	keyFile := fs.String("key-file", "", "read passphrase from file")
	keyStdin := fs.Bool("key-stdin", false, "read passphrase from stdin")
	return keyFile, keyStdin
}

func cmdLock(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ExitOnError)
	src := fs.String("src", "workspace", "plaintext source directory")
	vault := fs.String("vault", "vault", "encrypted vault directory")
	clean := fs.Bool("clean", false, "remove plaintext files from workspace after locking")
	armor := fs.Bool("armor", false, "write base64-armored .enc.b64 text files instead of binary .enc")
	keyFile, keyStdin := addKeyFlags(fs)
	_ = fs.Parse(args)

	pass, err := ResolvePassphrase(*keyFile, *keyStdin)
	if err != nil {
		return err
	}
	var stats LockStats
	if *armor {
		stats, err = LockDirArmor(*src, *vault, pass, *clean, os.Stdout)
	} else {
		stats, err = LockDir(*src, *vault, pass, *clean, os.Stdout)
	}
	if err != nil {
		return err
	}
	fmt.Printf("\nSummary: encrypted=%d (new=%d, changed=%d), skipped=%d\n",
		stats.Encrypted, len(stats.NewFiles), len(stats.ModifiedFiles), stats.Skipped)
	if len(stats.NewFiles) > 0 {
		fmt.Printf("  New files     : %v\n", stats.NewFiles)
	}
	if len(stats.ModifiedFiles) > 0 {
		fmt.Printf("  Changed files : %v\n", stats.ModifiedFiles)
	}
	if len(stats.SkippedFiles) > 0 {
		fmt.Printf("  Skipped files : %v\n", stats.SkippedFiles)
	}
	return nil
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	vault := fs.String("vault", "vault", "encrypted vault directory")
	dst := fs.String("dst", "workspace", "plaintext destination directory")
	keyFile, keyStdin := addKeyFlags(fs)
	_ = fs.Parse(args)

	pass, err := ResolvePassphrase(*keyFile, *keyStdin)
	if err != nil {
		return err
	}
	stats, err := UnlockDir(*vault, *dst, pass, os.Stdout)
	if err != nil {
		return err
	}
	fmt.Printf("\nSummary: decrypted=%d\n", stats.Decrypted)
	if len(stats.DecryptedFiles) > 0 {
		fmt.Printf("  Decrypted files: %v\n", stats.DecryptedFiles)
	}
	return nil
}

func cmdCat(args []string) error {
	fs := flag.NewFlagSet("cat", flag.ExitOnError)
	keyFile, keyStdin := addKeyFlags(fs)
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		return fmt.Errorf("usage: hub cat [flags] <file.enc>")
	}
	pass, err := ResolvePassphrase(*keyFile, *keyStdin)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	blob, err := DecodeMaybeArmor(fs.Arg(0), raw)
	if err != nil {
		return err
	}
	plain, err := Decrypt(blob, pass)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(plain)
	return err
}

func cmdEnc(args []string) error {
	fs := flag.NewFlagSet("enc", flag.ExitOnError)
	in := fs.String("in", "", "input plaintext file")
	out := fs.String("out", "", "output .enc file (default: <in>.enc, or <in>.enc.b64 with -armor)")
	armor := fs.Bool("armor", false, "write base64-armored .enc.b64 text instead of binary .enc")
	keyFile, keyStdin := addKeyFlags(fs)
	_ = fs.Parse(args)

	if *in == "" {
		return fmt.Errorf("usage: hub enc -in <file> [-out <file.enc>]")
	}
	outPath := *out
	if outPath == "" {
		outPath = *in + vaultExt(*armor)
	}
	pass, err := ResolvePassphrase(*keyFile, *keyStdin)
	if err != nil {
		return err
	}
	plain, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	blob, err := Encrypt(plain, pass)
	if err != nil {
		return err
	}
	if *armor {
		blob = ArmorEncode(blob)
	}
	return os.WriteFile(outPath, blob, 0o644)
}

func cmdDec(args []string) error {
	fs := flag.NewFlagSet("dec", flag.ExitOnError)
	in := fs.String("in", "", "input .enc file")
	out := fs.String("out", "", "output plaintext file")
	keyFile, keyStdin := addKeyFlags(fs)
	_ = fs.Parse(args)

	if *in == "" || *out == "" {
		return fmt.Errorf("usage: hub dec -in <file.enc> -out <file>")
	}
	pass, err := ResolvePassphrase(*keyFile, *keyStdin)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	blob, err := DecodeMaybeArmor(*in, raw)
	if err != nil {
		return err
	}
	plain, err := Decrypt(blob, pass)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, plain, 0o600)
}

func cmdDedup(args []string) error {
	fs := flag.NewFlagSet("dedup", flag.ExitOnError)
	file := fs.String("file", "", "plaintext markdown/note file to deduplicate")
	inplace := fs.Bool("inplace", false, "write deduplicated result back to -file")
	vault := fs.String("vault", "", "check vault directory for duplicate .enc contents")
	keyFile, keyStdin := addKeyFlags(fs)
	_ = fs.Parse(args)

	if *file == "" && *vault == "" {
		return fmt.Errorf("usage: hub dedup -file <path> [-inplace] OR hub dedup -vault <dir>")
	}

	if *file != "" {
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		cleaned, removed := DedupMarkdown(raw)
		if *inplace {
			if err := os.WriteFile(*file, cleaned, 0o600); err != nil {
				return err
			}
			fmt.Printf("dedup %s: removed %d duplicate line(s)\n", *file, removed)
		} else {
			_, _ = os.Stdout.Write(cleaned)
			fmt.Fprintf(os.Stderr, "(removed %d duplicate line(s))\n", removed)
		}
	}

	if *vault != "" {
		pass, err := ResolvePassphrase(*keyFile, *keyStdin)
		if err != nil {
			return err
		}
		groups, err := FindDuplicateVaultFiles(*vault, pass)
		if err != nil {
			return err
		}
		if len(groups) == 0 {
			fmt.Println("vault dedup check: no duplicate files found")
			return nil
		}
		fmt.Printf("vault dedup check: found %d duplicate group(s):\n", len(groups))
		for i, g := range groups {
			fmt.Printf("  group %d: %v\n", i+1, g)
		}
	}
	return nil
}
