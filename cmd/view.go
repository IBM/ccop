//
// Copyright IBM Corp. 2025 - 2026
// SPDX-License-Identifier: Apache-2.0
//

package cmd

import (
	"encoding/base64"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/vmihailenco/msgpack/v5"
)

// viewCmd represents the check command
var (
	cliPayload string

	viewCmd = &cobra.Command{
		Use:   "view",
		Short: "View a payload",
		Long: `View a payload
For example:
ccop view --payload <base64>`,
		Run: func(cmd *cobra.Command, args []string) {
			var payloadJSON, err = base64.StdEncoding.DecodeString(cliPayload)

			if err != nil {
				fmt.Println("Error base64 decode: ", err)
				return
			}

			var m Meta

			err = msgpack.Unmarshal(payloadJSON, &m)

			if err != nil {
				panic(err)
			}

			switch m.Type {
			/*
				case "A":
			*/
			case "C":
				var p PayloadMessage

				fmt.Println("Payload: ")
				displayPacked(payloadJSON)
				if err = msgpack.Unmarshal(payloadJSON, &p); err != nil {
					panic(err)
				}

			default:
				fmt.Println("Warning: unsupported type:", m)
			}
			//}
		},
	}
)

func init() {
	rootCmd.AddCommand(viewCmd)
	viewCmd.PersistentFlags().StringVar(&cliPayload, "payload", "", "Base64 encoding of payload (JSON string)")
	_ = viewCmd.MarkPersistentFlagRequired("payload") // #nosec G104 -- only fails if flag name is wrong
}
