# Third-party notices

Some detections in this folder are **adapted from third-party open-source projects**. Each adapted
rule also carries a `source:` field and a source line in its own description. This file reproduces
the upstream licence(s) as required.

---

## ThreatDefence — agentic-attack-detections

- Project: <https://github.com/ThreatDefence/agentic-attack-detections>
- Licence: MIT
- Copyright: © 2026 ThreatDefence Pty Ltd and contributors

Detections adapted from this project (all alert-only, scoped to the range hostnames):

| File | Detection |
|---|---|
| `sentinel/agentic-artex-code-useragent.yaml` | ARTEX code-default user agent (norma WebFetch / update check) |
| `sentinel/agentic-three-tactics-15min.yaml` | Three ATT&CK tactics on one host, account or address in 15 minutes |
| `defender-xdr/agentic-artex-exec-wrapper.yaml` | ARTEX agent shell / recording-proxy markers on a host |
| `defender-xdr/agentic-ai-agent-attack-tools.yaml` | Attack tool started under an AI-agent CLI |

### MIT License

```
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
