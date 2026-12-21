# goks

A secure, single-file keystore library and command-line tool for Go.

## Overview

`goks` (Go keystore) stores up to **1,024** key-value entries in a single password-protected `.goks` file. Keys can be up to **32 bytes** long and values can be arbitrary binary or text data.

### v2 Security Design

- **Key derivation**: Per-file 16-byte random salt with **Argon2id** (`time=3`, `memory=64 MiB`, `threads=4`, 32-byte key).
- **Authenticated encryption**: **AES-256-GCM** with a fresh random 12-byte nonce per entry and per encrypted key name.
- **Encrypted metadata**: Key names and header fields are protected (header prefix authenticates the verifier; TOC slot index, state, lengths, and offset are bound as AAD to each encrypted key name; each value is bound to its key name as AAD).
- **File permissions**: New, compacted, and migrated keystore files are created with mode `0600`.
- **Secure deletion**: `Delete` zeros the entry's encrypted data region on disk and clears its TOC entry. `Compact` rewrites active entries contiguously with fresh nonces and atomically replaces the file.
- **Thread safety**: All `KeyStore` methods are safe for concurrent use.
- **Auto file extension**: Both `New` and `Open` (and `MigrateV1`/`MigrateV1To`) append `.goks` when a filename has no extension.

> **Upgrading from v1**: Legacy v1 (AES-ECB) files are not opened directly by `Open`. Use `goks.MigrateV1` / `goks.MigrateV1To` or `goks migrate` to upgrade them atomically to v2.

## Using goks as a Library

### Install

```sh
go get github.com/3dev/goks/v2
```

```go
import "github.com/3dev/goks/v2"
```

### Example

```go
// Create a new keystore
ks, err := goks.New("/tmp/appKeystore", "securepassword")
if err != nil {
	panic(err)
}
defer ks.Close()

if err := ks.Put("myKey1", []byte("secret-value")); err != nil {
	panic(err)
}

// Open an existing keystore
ks, err = goks.Open("/tmp/appKeystore.goks", "securepassword")
if err != nil {
	panic(err)
}
defer ks.Close()

keys := ks.Keys()
data, err := ks.Get("myKey1")
if err != nil {
	panic(err)
}
_ = keys
_ = data
```

### Public API

```go
func New(filename string, passkey string) (*KeyStore, error)
func Open(filename string, passkey string) (*KeyStore, error)
func MigrateV1(filename string, passkey string) error
func MigrateV1To(srcFilename, dstFilename, passkey string) error

func (ks *KeyStore) Close() error
func (ks *KeyStore) Count() int
func (ks *KeyStore) Keys() []string
func (ks *KeyStore) Put(key string, plainData []byte) error
func (ks *KeyStore) Get(key string) ([]byte, error)
func (ks *KeyStore) Delete(key string) error
func (ks *KeyStore) KeyInfo(key string) (KeyInfo, error)
func (ks *KeyStore) Compact() error
```

`KeyInfo` exposes `Key`, `DataLength`, `AllocatedLength`, and `Location`.

## Command Line Tool

### Passing the passkey

Commands resolve the passkey in this order:
1. `--pass <passkey>` flag
2. `GOKS_PASS` environment variable (recommended over `--pass` to avoid shell history / process list exposure)
3. Interactive hidden prompt when stdin is a terminal

### Commands

```sh
# Create a new keystore
GOKS_PASS=mysecret goks create --file sample1.goks

# Add a literal value (values containing '=' are supported)
GOKS_PASS=mysecret goks add --file sample1.goks --key db_url --value "postgres://user:pass@host/db?sslmode=require"

# Add file contents
GOKS_PASS=mysecret goks add --file sample1.goks --key server_cert --from-file server.crt

# List keys (sorted)
GOKS_PASS=mysecret goks list --file sample1.goks

# Retrieve a value (stdout or --out with mode 0600)
GOKS_PASS=mysecret goks get --file sample1.goks --key db_url
GOKS_PASS=mysecret goks get --file sample1.goks --key server_cert --out server.crt

# Keystore or per-key stats
GOKS_PASS=mysecret goks stats --file sample1.goks
GOKS_PASS=mysecret goks stats --file sample1.goks --key db_url

# Hexdump of a decrypted key's value
GOKS_PASS=mysecret goks hex --file sample1.goks --key db_url

# Delete a key
GOKS_PASS=mysecret goks delete --file sample1.goks --key db_url

# Compact the keystore file
GOKS_PASS=mysecret goks compact --file sample1.goks

# Migrate a legacy v1 keystore to v2 (in-place or to --out)
GOKS_PASS=mysecret goks migrate --file old.goks
GOKS_PASS=mysecret goks migrate --file old.goks --out new.goks

# Show version
goks version
```

## Development

```sh
make build   # Build build/goks
make test    # Run go test -race ./...
make run     # Run go run ./cmd
```

## License

goks is released under the MIT license.
