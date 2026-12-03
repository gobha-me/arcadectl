# Same-tick protection regression fixture

`TestRestoredProtectionWithinSameCTimeTickInvalidatesIdentity` covers issue
[#174](https://github.com/gobha-me/arcadectl/issues/174) through the four public
confirmation methods. It starts with a temporary private directory descriptor
and uses real `chmod` and `fsync` calls. The mode changes from `0600` to `0644`
and back to `0600` before confirmation or just after its directory sync.

Run the focused regression with:

```sh
go test ./internal/privatefs -run '^TestRestoredProtectionWithinSameCTimeTickInvalidatesIdentity$' -v
```

Each case checks up to 16 fresh files for equal ctime at the opening, exposed
and restored observations. It checks that the inode and contents stay the same,
that confirmation of the original identity returns `ErrChanged`, and that
confirmation of a fresh identity succeeds. A case skips when it exhausts the
fixtures without observing equal ctime. The verbose log records which cases
reached the behavior assertions.
