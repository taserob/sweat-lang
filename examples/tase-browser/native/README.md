# Tase Browser caption module

`gtk_caption_layout.swt` exports GTK 3's two module entry points using the
host ABI. It sets the decoration layout and font on each display. It only
opens GTK if the host has already loaded it. The Sweat object imports
`dlopen`, `dlsym` and `dlclose` from the host process.

The launcher uses a checked-in x86-64 Linux module in
`../src/caption_image.swt` so a direct Sweat build can run standalone.
The launcher decodes the image into a sealed file descriptor. It does
not read a shared object from disk at launch.

Run these commands in the repository root after editing the module.

```sh
make embed-caption
python3 tests/test_caption.py --strict
make browser
```

The regeneration target builds a Sweat object with `--emit-obj`, links it
with the system ELF linker and runs `embed.swt`. The host imports require
dynamic relocations, which Sweat's standalone `--dylib` mode excludes.
Ordinary browser builds leave the checked-in image untouched.

The test checks the recorded source and image hashes, exercises both
shared objects from sealed descriptors, verifies ELF permissions and
checks the GTK arguments with a Sweat fixture. `--strict` additionally
requires the same image bytes, which can vary with compiler or linker
version. Pass `--gtk` in a graphical session to test the settings against
GTK 3 on a real display.
