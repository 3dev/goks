package main

import (
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildCompactCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string

	compactCmd := &cobra.Command{
		Use:   "compact",
		Short: "compact the go keystore file",
		Long:  "rewrites the keystore file to reclaim space from deleted entries and re-encrypt active entries with fresh nonces",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := normalizeFilename(filename)
			before, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("unable to stat keystore (%s): %w", path, err)
			}

			ks, err := openKeyStore(cmd, path, passkey)
			if err != nil {
				return fmt.Errorf("unable to open keystore (%s): %w", path, err)
			}
			defer ks.Close()

			if err := ks.Compact(); err != nil {
				return fmt.Errorf("unable to compact keystore (%s): %w", path, err)
			}

			after, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("unable to stat compacted keystore (%s): %w", path, err)
			}

			fmt.Fprintln(cmd.OutOrStdout(), color.GreenString("compacted '%s': %d bytes -> %d bytes", path, before.Size(), after.Size()))
			return nil
		},
	}

	compactCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	compactCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	_ = compactCmd.MarkFlagRequired("file")

	rootCmd.AddCommand(compactCmd)
}
