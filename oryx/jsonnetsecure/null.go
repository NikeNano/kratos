// Copyright © 2024 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jsonnetsecure

import "bytes"

// maxScanTokenSize bounds the bufio.Scanner buffer used by the parent/worker
// jsonnet pipe protocol. The default bufio.Scanner cap is 64 KiB, which is too
// small for large hook contexts (e.g. OAuth login flows that carry request
// headers, cookies and nested return_to URLs). 4 MiB gives ample headroom while
// still bounding worst-case memory and evaluation time.
const maxScanTokenSize = 4 * 1024 * 1024

// scanBuffer returns the initial buffer to pair with maxScanTokenSize when
// configuring a null-delimited scanner via scanner.Buffer.
func scanBuffer() []byte { return make([]byte, 0, 64*1024) }

func splitNull(data []byte, atEOF bool) (advance int, token []byte, err error) {
	// Look for a null byte; if found, return the position after it,
	// the data before it, and no error.
	if i := bytes.IndexByte(data, 0); i >= 0 {
		return i + 1, data[0:i], nil
	}

	// If we're at EOF, we have a final, non-terminated word. Return it.
	if atEOF && len(data) != 0 {
		return len(data), data, nil
	}

	// Request more data.
	return 0, nil, nil
}
