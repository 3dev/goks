package main

import (
	"fmt"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func buildStatsCommand(rootCmd *cobra.Command) {
	var passkey string
	var filename string
	var key string

	statsCmd := &cobra.Command{
		Use:   "stats",
		Short: "provides the statistics of the go keystore file",
		Long:  "displays statistics regarding the go keystore file or a specific key",
		RunE: func(cmd *cobra.Command, args []string) error {
			ks, err := openKeyStore(cmd, filename, passkey)
			if err != nil {
				return fmt.Errorf("unable to open keystore (%s): %w", filename, err)
			}
			defer ks.Close()

			out := cmd.OutOrStdout()
			if key == "" {
				fmt.Fprintln(out, color.CyanString("go keystore file:\t'%s'", filename))
				fmt.Fprintln(out, color.CyanString("number of items:\t%d", ks.Count()))
				keys := ks.Keys()
				if len(keys) > 0 {
					fmt.Fprintf(out, "first key:\t\t%q\n", keys[0])
				}
				return nil
			}

			kInfo, err := ks.KeyInfo(key)
			if err != nil {
				return fmt.Errorf("unable to get key info for '%s': %w", key, err)
			}

			fmt.Fprintln(out, "key info:")
			fmt.Fprintln(out, color.CyanString("  key name:\t\t%s", kInfo.Key))
			fmt.Fprintln(out, color.CyanString("  data length:\t\t%d bytes \t[%.2f KB]", kInfo.DataLength, float64(kInfo.DataLength)/1024.0))
			fmt.Fprintln(out, color.CyanString("  allocated space:\t%d bytes \t[%.2f KB]", kInfo.AllocatedLength, float64(kInfo.AllocatedLength)/1024.0))
			fmt.Fprintln(out, color.CyanString("  file position:\t%d bytes \t[%.2f KB]", kInfo.Location, float64(kInfo.Location)/1024.0))
			return nil
		},
	}

	statsCmd.Flags().StringVar(&passkey, "pass", "", "keystore access password (or set GOKS_PASS)")
	statsCmd.Flags().StringVar(&filename, "file", "", "filename for the keystore")
	statsCmd.Flags().StringVar(&key, "key", "", "get details for the key")

	_ = statsCmd.MarkFlagRequired("file")

	rootCmd.AddCommand(statsCmd)
}
