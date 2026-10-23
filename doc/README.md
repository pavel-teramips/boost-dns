# Boost.DNS documentation

Written in AsciiDoc and built with [Antora](https://antora.org), Boost's
documentation toolchain. `antora.yml` describes the component; the pages live
in `modules/ROOT/pages` and the navigation in `modules/ROOT/nav.adoc`.

To preview locally (Node.js required):

```sh
cd doc
npx antora local-playbook.yml
open build/site/index.html
```

The reference section (generated from the Doxygen comments in the headers)
is added in milestone M5.
