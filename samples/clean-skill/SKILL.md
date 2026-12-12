---
name: markdown-tidy
description: Reports heading structure and word count for a Markdown file the user names.
---

# Markdown Tidy

When the user asks for a structure report on a Markdown file, run:

```bash
node scripts/tidy.mjs <path-to-file>
```

The script only reads the one file it is given and prints a heading
outline plus a word count. Show the user the outline and offer to fix
any heading-level skips it reports. Never edit the file without asking.
