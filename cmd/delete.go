package main

import (
	"fmt"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildDeleteCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var key string

	deleteCmd := &cobra.Command{
		Use:   "delete",
		Short: "delete a key from the go keystore file",
		Long:  "removes a key and zeros its encrypted data region on disk",
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeyStore(cmd, filename, passkey)
			if err != nil {
				return fmt.Errorf("unable to open keystore (%s): %w", filename, err)
			}
			defer ks.Close()

			if err := ks.Delete(key); err != nil {
				return fmt.Errorf("unable to delete key '%s': %w", key, err)
			}

			fmt.Fprintln(cmd.OutOrStdout(), color.GreenString("deleted key '%s' from keystore", key))
			return nil
		},
	}

	deleteCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	deleteCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	deleteCmd.Flags().StringVar(&key, "key", "", "key to delete")

	_ = deleteCmd.MarkFlagRequired("file")
	_ = deleteCmd.MarkFlagRequired("key")

	rootCmd.AddCommand(deleteCmd)
}
