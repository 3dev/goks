package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildAddCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var key string
	var value string
	var fromFile string

	addCmd := &cobra.Command{
		Use:   "add",
		Short: "add a new entry into the go keystore file",
		Long:  "add a new entry into the go keystore file using --value or --from-file",
		RunE: func(cmd *cobra.Command, args []string) error {
			hasValue := cmd.Flags().Changed("value")
			hasFile := cmd.Flags().Changed("from-file")
			if hasValue == hasFile {
				return errors.New("specify exactly one of --value or --from-file")
			}

			var payload []byte
			if hasFile {
				var err error
				payload, err = os.ReadFile(fromFile)
				if err != nil {
					return fmt.Errorf("error reading file (%s): %w", fromFile, err)
				}
			} else {
				payload = []byte(value)
			}

			ks, err := openKeyStore(cmd, filename, passkey)
			if err != nil {
				return fmt.Errorf("error opening go keystore file (%s): %w", filename, err)
			}
			defer ks.Close()

			if err := ks.Put(key, payload); err != nil {
				return fmt.Errorf("error storing key '%s': %w", key, err)
			}

			if hasFile {
				fmt.Fprintln(cmd.OutOrStdout(), color.GreenString("added file (%s) under key '%s'", fromFile, key))
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), color.GreenString("added key '%s' into keystore", key))
			}
			return nil
		},
	}

	addCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	addCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	addCmd.Flags().StringVar(&key, "key", "", "the item's key")
	addCmd.Flags().StringVar(&value, "value", "", "the item's value")
	addCmd.Flags().StringVar(&fromFile, "from-file", "", "read the item's value from a file")

	_ = addCmd.MarkFlagRequired("file")
	_ = addCmd.MarkFlagRequired("key")

	rootCmd.AddCommand(addCmd)
}
