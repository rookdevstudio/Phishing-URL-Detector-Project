# Verification

Run these commands from the project root. The JavaScript smoke checks use Node.js.

```sh
python -m unittest discover -s tests
node tests/check_tools.cjs
node tests/check_ui.cjs
```
