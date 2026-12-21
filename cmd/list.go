package main

import (
	"fmt"
	"slices"

	"github.com/spf13/cobra"
)

func buildListCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list all keys in the go keystore file",
		Long:  "prints all active keys sorted alphabetically, one per line",
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeyStore(cmd, filename, passkey)
			if err != nil {
				return fmt.Errorf("unable to open keystore (%s): %w", filename, err)
			}
			defer ks.Close()

			keys := ks.Keys()
			slices.Sort(keys)
			out := cmd.OutOrStdout()
			for _, k := range keys {
				fmt.Fprintln(out, k)
			}
			return nil
		},
	}

	listCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	listCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	_ = listCmd.MarkFlagRequired("file")

	rootCmd.AddCommand(listCmd)
}
