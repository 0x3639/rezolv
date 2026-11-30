# Third-Party Notices

Rezolv (`rezolv`) is licensed under the [MIT License](./LICENSE). This project incorporates or relies on third-party open-source components and self-hosted font assets whose licenses require attribution or notice preservation.

---

## 1. Bend 2 Compiler & Emitted JavaScript Runtime Shims

- **Component:** Bend 2 (`bendlang/bend`, formerly `HigherOrderCO/Bend2`)
- **Upstream Repository:** <https://github.com/bendlang/bend>
- **License:** Apache License, Version 2.0 (`Apache-2.0`)
- **Usage in Rezolv:** Rezolv's formal specifications and proofs (`formal/**/*.bend`) and domain logic are original works licensed under the MIT License. Any small JavaScript runtime helper shims emitted by the Bend 2 compiler into compiled ES Module kernels (`src/core/generated/*.mjs`) are attributed under the Apache License, Version 2.0.

```text
Copyright Bend 2 / HigherOrderCO Contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

---

## 2. `@fontsource/lato` & Lato Typeface

- **Component:** `@fontsource/lato` (self-hosted WOFF2 weights `400`, `400-italic`, `700`, `900` bundled via Vite so strict `font-src 'self'` CSP is maintained without third-party font CDNs)
- **Packaging Repository:** <https://github.com/fontsource/font-files> (Fontsource packaging: MIT License)
- **Typeface Author:** Copyright (c) 2010–2014, Łukasz Dziedzic (tyPoland), with Reserved Font Name "Lato"
- **Font License:** SIL Open Font License, Version 1.1 (`OFL-1.1`)
- **Usage in Rezolv:** Self-hosted unmodified font software distributed with the web client bundle.

```text
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the Copyright
Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to endorse or promote products derived from
this software without specific prior written permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, SPECIAL, OR
CONSEQUENTIAL DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE USE OR
INABILITY TO USE THE FONT SOFTWARE OR FROM OTHER DEALINGS IN THE FONT
SOFTWARE.
```

---

## 3. Runtime npm Dependencies & Automated License Verification

All JavaScript/TypeScript runtime dependencies declared in `package.json` are verified in CI and release pipelines against MIT-compatible permissive licenses (`MIT`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, and `OFL-1.1` for self-hosted font files). Tagged GitHub Releases publish a full CycloneDX Software Bill of Materials (SBOM) enumerating exact versions and licenses for all bundled dependencies.
