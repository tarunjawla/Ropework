# Plugins: keeping private keys in a key service, a hardware token or a keychain

A Ropework private key can be locked by a **plugin** instead of a passphrase. The plugin
keeps the key that unlocks it somewhere safer than a passphrase in someone's head: a cloud
key service (AWS KMS, Google Cloud KMS), HashiCorp Vault, an HSM behind one of those, a
YubiKey, or the operating system's keychain.

```bash
ropework keygen --out me --lock-with aws-kms:alias/ropework
ropework lock old.key --out new.key --lock-with vault:ropework   # move an existing key
ropework inspect me.key                                          # shows which plugin
```

Ropework's own keys (ML-KEM, HQC, RSA, NTRU Prime and the two signature keys) still live in
the key file. Key services and hardware tokens don't support most of these algorithms, so
they can't hold the keys themselves. What they hold is the **32-byte key that unlocks the
file**: without the service, the file is useless, and the service's access rules, audit log
and HSM decide who can open it.

## Reference plugins

They are in [`plugins/`](../plugins). Copy the ones you need to a folder on your `PATH`.

| Plugin | Argument | Needs |
| --- | --- | --- |
| `aws-kms` | key ID, ARN or alias | AWS CLI v2 and credentials. For an HSM, a KMS key in a CloudHSM key store |
| `gcp-kms` | full key name, `projects/…/cryptoKeys/…` | `gcloud`. For an HSM, a key with `--protection-level hsm` |
| `vault` | transit key name | `vault`, `VAULT_ADDR` and a token. `VAULT_TRANSIT_MOUNT` if not `transit` |
| `macos-keychain` | item name, new for each key | macOS |
| `secret-service` | item name, new for each key | Linux desktop keyring and `secret-tool` |
| `yubikey` | slot, `1` or `2` | `ykman`, and a slot set up with `ykman otp chalresp --generate --touch 2` |

The keychain and keyring plugins keep the unlock key in an item named by the argument
(`ropework` if there is none). Each key needs its own item: they refuse to replace one,
because it would make the key it unlocks impossible to open. So when you rotate a key, give
the new one a new name, such as `--lock-with macos-keychain:me-2`.

**They are tested only through the protocol, with a stand-in service, not against the real
services.** Read one before relying on it, and try it with a test key first: if a plugin
can't unwrap, the private key can't be opened. For keys you can't afford to lose, also keep
a recovery key (see the README) or a second copy locked another way with `ropework lock`.

## Writing a plugin

A plugin is any program called `ropework-plugin-NAME` on the `PATH`. `NAME` uses only `a-z`,
`0-9` and `-`, and doesn't start with `-`. The user writes `--lock-with NAME:ARGUMENT`; the
argument can be empty and must not contain control characters. It is saved in the key file
in the clear, so it must not be secret: use it for a key ID or an item name.

Ropework runs the plugin twice in a key's life, or more:

```
ropework-plugin-NAME wrap ARGUMENT      # when the key file is made
ropework-plugin-NAME unwrap ARGUMENT    # each time it is opened
```

- **Standard input** gets one line: base64 (RFC 4648, with padding) of the input, then a
  newline. For `wrap` it is the 32-byte unlock key. For `unwrap` it is what `wrap` answered.
- **Standard output** must start with one line of base64: for `wrap`, the wrapped key (at
  most 65,535 bytes); for `unwrap`, the 32-byte unlock key. Anything after the first line is
  ignored.
- **Standard error** goes straight to the person, for messages such as "touch your key".
- **Exit status** 0 means success. Anything else is reported as a failure, and nothing is
  saved.

Don't put the unlock key on a command line (other users can see those) or in a temporary
file. The reference plugins show how to pass it on standard input to each tool.

The wrapped key doesn't need to be authenticated: if it is changed, or the service returns
a different key, the key file's seal check fails and Ropework says the plugin gave back the
wrong key. The plugin name and argument are covered by the same check, so they can't be
swapped for others. The file format is in [SPEC.md section 4.3](../SPEC.md).
