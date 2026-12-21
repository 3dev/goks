package main

import (
	"encoding/hex"
	"fmt"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildHexCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var key string

	hexCmd := &cobra.Command{
		Use:   "hex",
		Short: "hex of a key",
		Long:  "displays the hexdump of a key within the go keystore file",
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeyStore(cmd, filename, passkey)
			if err != nil {
				return fmt.Errorf("unable to open keystore (%s): %w", filename, err)
			}
			defer ks.Close()

			kInfo, err := ks.KeyInfo(key)
			if err != nil {
				return fmt.Errorf("unable to get key info for '%s': %w", key, err)
			}

			data, err := ks.Get(key)
			if err != nil {
				return fmt.Errorf("unable to get key '%s': %w", key, err)
			}

			out := cmd.OutOrStdout()
			fmt.Fprintln(out)
			fmt.Fprintln(out, "key info:")
			fmt.Fprintf(out, "  key name:\t\t%s\n", kInfo.Key)
			fmt.Fprintf(out, "  data length:\t\t%d bytes \t[%.2f KB]\n", kInfo.DataLength, float64(kInfo.DataLength)/1024.0)
			fmt.Fprintf(out, "  allocated space:\t%d bytes \t[%.2f KB]\n", kInfo.AllocatedLength, float64(kInfo.AllocatedLength)/1024.0)
			fmt.Fprintf(out, "  file position:\t%d bytes \t[%.2f KB]\n", kInfo.Location, float64(kInfo.Location)/1024.0)
			fmt.Fprintln(out)
			fmt.Fprintln(out, "data:")
			fmt.Fprintln(out, color.CyanString("%s", hex.Dump(data)))
			return nil
		},
	}

	hexCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	hexCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	hexCmd.Flags().StringVar(&key, "key", "", "get hexdump for the key")

	_ = hexCmd.MarkFlagRequired("file")
	_ = hexCmd.MarkFlagRequired("key")

	rootCmd.AddCommand(hexCmd)
}
