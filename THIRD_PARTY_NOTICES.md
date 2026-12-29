# Third-Party Notices & Proprietary Binary Policy

## 1. Chromium Widevine CDM Interface Headers (BSD-3-Clause)

The following header files in `native/cdm/` originate from the Chromium project:

- `native/cdm/content_decryption_module.h`
- `native/cdm/content_decryption_module_export.h`

```
Copyright (c) 2012-2017 The Chromium Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## 2. No Proprietary Binaries Distributed

This repository **does not include, redistribute, or host** Google's proprietary
`libwidevinecdm.so` binary, Google Chrome packages, DRM keys, server certificates,
or streaming service credentials.

Users must obtain an official Google Chrome `linux_arm64` Widevine CDM binary
independently in compliance with applicable licenses and terms of service, and
may use the provided open-source ELF compatibility tooling (`scripts/patch_cdm.py`)
for HarmonyOS NEXT (`aarch64-linux-ohos`) research and playback integration.
