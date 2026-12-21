package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/3dev/goks/v2"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildCreateCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var overwrite bool

	createCmd := &cobra.Command{
		Use:   "create",
		Short: "creates a new go keystore file",
		Long:  "creates a new go keystore file",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := normalizeFilename(filename)

			_, err := os.Stat(path)
			if err == nil && !overwrite {
				return fmt.Errorf("'%s' already exists, use --overwrite flag to overwrite the file", path)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("unable to stat '%s': %w", path, err)
			}

			resolvedPass, err := resolvePasskey(cmd, passkey)
			if err != nil {
				return err
			}

			ks, err := goks.New(path, resolvedPass)
			if err != nil {
				return fmt.Errorf("error creating go keystore file (%s): %w", path, err)
			}
			defer ks.Close()

			fmt.Fprintln(cmd.OutOrStdout(), color.CyanString("Created go keystore file '%s' successfully", path))
			return nil
		},
	}

	createCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	createCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	createCmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite the keystore file if it exists")
	_ = createCmd.MarkFlagRequired("file")

	rootCmd.AddCommand(createCmd)
}
