package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func buildGetCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var key string
	var outPath string

	getCmd := &cobra.Command{
		Use:   "get",
		Short: "retrieve the value of a key from the keystore",
		Long:  "decrypts and writes the value stored under a key to stdout or --out",
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeyStore(cmd, filename, passkey)
			if err != nil {
				return fmt.Errorf("unable to open keystore (%s): %w", filename, err)
			}
			defer ks.Close()

			data, err := ks.Get(key)
			if err != nil {
				return fmt.Errorf("unable to get key '%s': %w", key, err)
			}

			if outPath != "" {
				if err := os.WriteFile(outPath, data, 0600); err != nil {
					return fmt.Errorf("unable to write output file (%s): %w", outPath, err)
				}
				return nil
			}

			// Write raw decrypted bytes with no trailing newline so binary values remain intact.
			_, err = cmd.OutOrStdout().Write(data)
			return err
		},
	}

	getCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	getCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	getCmd.Flags().StringVar(&key, "key", "", "key to retrieve")
	getCmd.Flags().StringVar(&outPath, "out", "", "write decrypted bytes to file (mode 0600)")

	_ = getCmd.MarkFlagRequired("file")
	_ = getCmd.MarkFlagRequired("key")

	rootCmd.AddCommand(getCmd)
}
