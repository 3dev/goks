package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/3dev/goks/v2"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildMigrateCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var outPath string
	var overwrite bool

	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "upgrade a legacy v1 keystore file to v2 format",
		Long:  "decrypts a legacy v1 (.goks) keystore file and atomically rewrites it using Argon2id + AES-256-GCM (v2)",
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPass, err := resolvePasskey(cmd, passkey)
			if err != nil {
				return err
			}

			srcPath := normalizeFilename(filename)
			if outPath != "" {
				dstPath := normalizeFilename(outPath)
				_, err := os.Stat(dstPath)
				if err == nil && !overwrite {
					return fmt.Errorf("'%s' already exists, use --overwrite flag to overwrite the file", dstPath)
				}
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("unable to stat '%s': %w", dstPath, err)
				}

				if err := goks.MigrateV1To(srcPath, dstPath, resolvedPass); err != nil {
					return fmt.Errorf("migration failed: %w", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), color.GreenString("migrated '%s' -> '%s' (v2)", srcPath, dstPath))
				return nil
			}

			if err := goks.MigrateV1(srcPath, resolvedPass); err != nil {
				return fmt.Errorf("migration failed: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), color.GreenString("migrated '%s' to v2 format", srcPath))
			return nil
		},
	}

	migrateCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	migrateCmd.Flags().StringVar(&filename, "file", "", "source v1 keystore filename")
	migrateCmd.Flags().StringVar(&outPath, "out", "", "optional destination filename for migrated v2 keystore")
	migrateCmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite --out file if it exists")

	_ = migrateCmd.MarkFlagRequired("file")

	rootCmd.AddCommand(migrateCmd)
}
