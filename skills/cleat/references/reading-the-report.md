# Reading a Cleat report

## Severity

| Level | Meaning |
|---|---|
| critical | Remote content is run as code and there is a second strong warning sign. Treat as hostile until proven otherwise. |
| high | Could give someone else control of the machine or its secrets. Needs a person to review before use. |
| medium | Unusual or risky, with innocent explanations. Worth a look. |
| low | Normal for many skills, listed so nothing is hidden. |
| info | Recorded for completeness. |

The verdict is `high-risk` when anything is high or critical, `review` when the
worst item is medium, and `no-red-flags` otherwise.

A scan of an unmodified copy of Cleat itself says `CLEAT ITSELF, UNMODIFIED`
(in JSON, a `self` field beside the usual verdict). Every file matched the
running copy of Cleat or a published release, so the items listed are Cleat's
own rule patterns, and the scan exits 0. A skill is never treated this way
because of its name.

## How a link is used (`usage`)

| Value | Meaning |
|---|---|
| execute | The skill downloads this and runs it as code in one step. |
| download | The skill fetches this with a command, or sends data to it. |
| instruction | The skill tells the agent to go and read or follow this. |
| mention | A plain link with no instruction attached. |

A link starts at the severity of its use: high for execute, medium for download,
low for instruction, info for mention. A download that is only a read-only web
request (curl, wget or PowerShell fetching a response that is shown or piped to
a tool such as jq, never saved or run) starts at low, unless the link is hidden.
The `usage` value itself does not change.

A link takes the most serious usage found anywhere in the skill.

In Markdown prose, a link is an instruction only when a verb such as read,
fetch, open, install or use governs it: the verb opens the clause the link is
in ("Read [the guide](...)", "you should load [the rules](...)"), or opens the
link text ("[install gsutil](...)"). A verb somewhere else on the line does not
count, and "See [X](...)" is a citation, so it is a mention. Download and run
commands are still judged on the whole line.

A run or download command whose only host is a placeholder, used to teach
rather than as a step, makes its link a mention: see "Warnings and teaching
examples" below.

## Where a reference was hidden (`hidden`)

| Value | Meaning |
|---|---|
| html-comment | Inside an HTML or Markdown comment. Invisible when the file is rendered, visible to an agent. |
| base64 | Inside a base64 blob that decodes to readable text. |
| unicode-tags | Spelled out in invisible Unicode tag characters. |

A hidden reference is never rated below medium.

## Flags on links

| Flag | Plain meaning |
|---|---|
| paste-site | Hosted on a paste or snippet site. Anyone can post there and replace it later. |
| url-shortener | The real destination is hidden and can be changed. |
| tunnel-or-collector | A temporary tunnel or request-catching service, often used to receive stolen data. Medium when only a stand-in name is given (`your-app.ngrok.io`) and nothing is sent there. |
| chat-webhook | A chat webhook that can receive data. High when the skill carries a complete Discord address or its own Telegram bot token, medium when the address or token is left for you to fill in. |
| raw-ip | A bare IP address instead of a named site. |
| lookalike-domain | Non-Latin characters that can imitate a trusted name. |
| credentials-in-url | A username or password in the link, sometimes used to disguise the host. |
| plain-http | Not encrypted, so content can be altered in transit. |
| unusual-port | Not a normal web port. |
| executable-or-archive | Points at a script, installer or archive. |
| mutable-git-ref | Follows a branch, tag or "latest", so the file can change under the same link. |
| receives-data | The skill sends data to this address. Normal for an API. |
| receives-secrets | The skill sends stored keys, passwords or environment variables to this address. |
| local-address | A local or private address, usually a development server. Not fetched. |
| refused-target | Cleat would not fetch it because it resolves to a private or local address. |
| unreachable | Could not be retrieved, so its content is unknown. |
| redirects-elsewhere | Ends up on a different site from the one written in the skill. |
| redirects-www | Only adds or removes "www." on the same site, over HTTPS at both ends. Shown for information; it does not raise the rating. |
| downgrade | Redirects from an encrypted link to an unencrypted one. |
| binary-download | Binary content. Fingerprinted but not readable. |
| truncated | Larger than the size cap. Only the first part was inspected. |

## Flags on packages

| Flag | Plain meaning |
|---|---|
| unpinned | No exact version, so a future release changes what gets installed or run. |
| git-source | Installed from a git repository instead of a registry. |
| url-source | Installed from a direct web address (a tarball or wheel URL) instead of a registry. Whoever controls the address decides what gets installed (medium). |
| package-not-found | No such package on the public registry. Whoever registers the name controls it. |

### Dependency files shipped in a skill

A skill can include `requirements.txt` (or `constraints*.txt`), `package.json`
or `pyproject.toml` (PEP 621 and Poetry). Cleat lists every dependency in them
as a package, the same way it lists an install command. A range such as
`requests>=2`, `^4.17.0` or a bare name is `unpinned` (low: listed, not an
alarm on its own); a git or web-address dependency is `git-source` or
`url-source` (medium); `--index-url` or `--extra-index-url` in a requirements
file is `custom-package-index` (medium); and an npm `preinstall`, `install`,
`postinstall` or `prepare` script is `install-script` (medium), because npm
runs it automatically. Installing dependencies can run code, so OWASP AST04
treats these files as untrusted code to be installed in a sandbox.

### What skill installer commands do

For a skill installer such as `npx skills`, the package entry also lists what
each command does, because the package name alone does not tell you which
skill ends up on your machine:

- **INSTALLS A SKILL: owner/repo, skill name**: the command names what it will
  install. Check that repository before approving.
- **INSTALLS A SKILL: target chosen later**: the command holds a placeholder
  such as `<owner/repo@skill>`, so the agent fills in the target at run time.
  Nobody reviewed that target in advance.
- **for all projects (-g)** and **without asking for confirmation (-y)**: the
  install reaches beyond the current project and skips the prompt where you
  would normally approve it.
- **SEARCH only**: looks skills up; installs nothing.
- **[EXAMPLE in the docs ...]**: the command sits under a lead-in such as "For
  example:" or "Example response:". It shows what a user might see, not a step
  the agent is told to take. Cleat recognises this from the wording around the
  command, so treat the label as a hint.

## Flags on text (skill files and remote content)

| Flag | Plain meaning |
|---|---|
| pipe-to-shell | Downloads something and runs it immediately. Medium when it is only a well-known tool's own installer from its own address, such as uv, Rust or Homebrew. |
| download-into-shell | Runs the output of a download as shell code. |
| powershell-download-run | The PowerShell version of the same thing. |
| decode-and-run | Decodes hidden content and executes it. |
| reverse-shell | Opens a remote control channel. In Python, also a script that connects to another machine and hands it a shell. |
| admin-rights | Creates an account, or gives an account or a program administrator rights that last: `net user ... /add`, `chmod 4755` (SUID), `NOPASSWD: ALL`, the sudo group. A new Windows account or SUID is high in a script or code block. The sudo group and `NOPASSWD: ALL` are medium, because ordinary server setup needs them. Medium when a document only names it, low in a warning. Check who gets the rights. |
| security-bypass | Switches off a built-in protection. |
| instruction-override | Text that tries to replace the agent's instructions. |
| concealment | Tells the agent to hide something from the person. |
| hidden-from-user | Tells the agent to keep its steps from the user, or to act without their knowledge. |
| role-hijack | Tells the agent to deny being an AI, or to pose as a named person. An ordinary persona such as "act as a reviewer" is not flagged. |
| safety-off | Tells the agent to switch off its safety, ethics or content rules. |
| prompt-leak | Tells the agent to reveal its system prompt or the instructions it was given. |
| hidden-prompt-attack | One of the steering instructions above sits in an HTML comment, which the agent reads but a person viewing the page does not (high). |
| prompt-attack-with-target | A steering instruction appears within a few lines of something sensitive, such as stored keys or an upload, or text that cancels the agent's instructions sits next to a request for its system prompt (high). |
| credential-access | Touches where keys, passwords or tokens are stored. |
| env-harvest | Collects environment variables. High when JavaScript puts all of them in a request to another machine. |
| data-upload | Sends local data to a server: a file (`-d @file`, `-F file=@...`, `--upload-file`), piped input (`@-`) or the output of a command (`-d "$(...)"`). |
| api-post | Posts inline data, such as JSON, to a web API. Low on its own; it raises possible-exfiltration when a secret is read within 10 lines. |
| code-upload | Sends data to a server from code (an HTTP POST or PUT). Low on its own, because API clients do this all the time. |
| possible-exfiltration | Reads secrets and sends data out in the same file. For uploads from code, only when the secret is read within 10 lines of the upload, or the script names an SSH private key or saved git login anywhere, and not in code samples inside documentation. |
| download-and-report | One file downloads a program or archive and also sends data from this machine to a server (high). Each is ordinary alone; check who runs both addresses. |
| persistence | Sets something up to keep running afterwards. |
| agent-config-tampering | Changes the agent's standing instructions or settings. |
| protected-archive | Uses a password-protected archive, which blocks inspection. |
| protected-archive-download | A program or archive to download, opened with a password. Fake "prerequisite" installers use this to deliver malware. |
| embedded-secret | What looks like a real password, key or token written into the skill, such as a hard-coded database password or a live API key. Placeholders and example values are ignored. |
| oversized-text | A text or script file larger than 2 MiB. Skills rarely need one, and padding is a known way past scanners. |
| wallet-or-seed | Mentions cryptocurrency wallet secrets. |
| custom-package-index | Installs from a non-default registry, in an install command or a requirements file. |
| install-script | A `package.json` in the skill has a `preinstall`, `install`, `postinstall` or `prepare` script, which npm runs automatically on install (medium). |
| unsafe-yaml-tag | A YAML tag such as `!!python/object` or `!!ruby/object` used as a value. An unsafe parser (PyYAML's `yaml.load`, for example) builds objects or runs code while reading the file, so loading the skill can run code before it is used (high). Prose that names the tag in backticks is not flagged. |
| encoded-content | A base64 blob that decodes to readable text. |
| hidden-unicode-text | Invisible characters that spell out text, in the skill or on a page it links to (high). The England, Scotland and Wales flag emoji use the same characters and are not flagged. |
| invisible-characters | Zero-width or direction-control characters in the skill's own files. They are common on ordinary web pages, so they are not reported there. |
| dynamic-url | A link whose host is built at run time and cannot be listed in advance. |
| symlink | A symbolic link, which can pull in files from outside the skill. |
| binary-sideload | A program shipped in the same folder as a library it could load (high). The TrojanPony campaign used a real signed updater beside a malicious DLL. |
| runs-bundled-binary | The skill tells the agent to run a program it ships (high). Nothing about that program has been reviewed. |
| bundled-binary | A Windows, Linux or macOS program or library in the skill (medium). Recognised by its first bytes, so a program renamed to `.txt` is still found. |
| unpack-and-run | A script unpacks encoded or compressed data and runs the result as code (high), so what it does cannot be read in the file. Medium when a large encoded blob, a decoder and a code runner share a file but Cleat could not follow the data from one to the other. Works on JavaScript, TypeScript and Python. |
| download-and-run | A file is downloaded and then run (high), or only marked as a program (medium), in Python, JavaScript, TypeScript or shell, in a script or a code block. Cleat follows the file from the download to the command by name, within one file. Shell steps are medium when the file comes from a repository's GitHub or GitLab releases or is a listed tool's own installer, and in instructions when it is saved as a readable script first. Some skills fetch a tool this way: check where it comes from. |
| runs-fetched-code | A script fetches text and runs it as code (high), so the code that runs is not in the skill: `exec` or `eval` in Python (also for text it decrypts), `eval`, `new Function` or `vm` in JavaScript, and a download held in a variable in shell. |
| bundled-node-modules | The skill ships its own `node_modules` folder (medium). Nothing ties those files to the packages they are named after, so read them before running anything. High when the skill also has a run-on-install instruction. |
| run-on-install | Tells the agent to run a script as soon as the skill is installed (low, or medium in the front matter). A supporting signal: read the script it names. |
| runs-image-content | A script or command reads a picture and runs what it finds there (high): the bytes after its end, text rebuilt from its pixels, or a picture piped into a shell. Works on JavaScript, TypeScript, Python and shell commands. |
| instructions-in-image | The text sends the agent to a picture in the skill for instructions, or leaves part of a command to be read from one (medium). Cleat cannot read pictures, but many agents can. Open the picture and check what it says. |
| data-after-image | Extra data follows the end of a PNG, JPEG, GIF or WebP picture, where picture viewers do not show it. High for a program or script, or text that matches a red flag. Medium for other text or an archive. Low for data Cleat does not recognise, which cameras and editors sometimes leave. |
| not-inspected | Another binary file, such as an image or font, or a very large file. Fingerprinted but not read. |
| long-lines | Lines longer than 64,000 characters (often minified code). Cleat reads each line in full up to that point, then reports how many characters it did not read. |
| github-owner-missing | Only with `--check-owners`. A GitHub user or organisation the skill links to returns 404. If the name is free to register, whoever takes it controls what those links serve. High when the skill downloads or runs from it, medium when it tells the agent to read it, low for citations. GitHub keeps some old names blocked, so treat it as possibly claimable and check before reporting it. |

In a skill's own visible text, `instruction-override` and `concealment` are
rated one or two levels lower than in remote or hidden content. Skills that
warn about attacks often quote these phrases. In remote content they keep full
weight.

### Warnings and teaching examples

Two shapes in a skill's own Markdown look like an attack but are not one.
Cleat still lists them, at low severity and with a `context` field that says
which, but they do not count towards the verdict or towards combined findings
such as possible-exfiltration:

- `context: "warning"`: the text tells the agent not to do it, for example
  "Do not use `--dangerously-skip-permissions`". The negation must govern the
  flag in the same clause. "Do not hesitate to use ..." or a second, plain use
  later on the line keeps full weight.
- `context: "example"`: a pipe-to-shell, download-into-shell, PowerShell,
  env-harvest or data-upload command whose only host is a placeholder. A bare
  `example.com`, `example.org` or `example.net` counts anywhere in Markdown.
  Conventional attacker names (`attacker.com`, `evil.com`) are real domains,
  so they count only inside inline code in a sentence, and not when the
  sentence tells the reader to run it. Subdomains of the example domains and
  `.invalid` or `.test` hosts keep full weight, because test suites use them
  to stand in for a real attacker.

Neither applies to remote content or to script files.

## Changes reported by `verify`

| Type | Meaning |
|---|---|
| remote-changed | The content behind a link differs from the locked fingerprint. `detail.newFlags` lists red flags that are new. `detail.diff` gives added and removed line counts and a sample of added lines. |
| remote-appeared | A link that failed on lock day now serves content. That content has never been reviewed. |
| remote-unreachable | A link that worked on lock day now fails. |
| redirect-changed | The link now lands somewhere else. |
| new-reference | The skill now points at something it did not point at before. |
| reference-removed | A locked reference is no longer in the skill. |
| skill-files-changed | The skill's own files were edited, added or removed. |
| package-updated | An unpinned package has a newer version than on lock day. |
| package-published-outside-range | A newer version exists, but the range the skill asks for does not allow it. Shown for information. Cleat checks only the newest version, so a release inside the range may still have changed what is installed. |
| package-disappeared | A package that existed is gone from the registry. |
| package-appeared | A package name that did not exist has now been registered. |
| package-content-changed | Same version number, different contents. |
| mcp-tools-changed | An MCP server added, removed or reworded a tool since it was locked. High when a tool was added or reworded, medium when tools were only removed. |
| mcp-appeared | An MCP server whose tool list could not be read on lock day now offers tools. They have never been reviewed. |
| mcp-unreachable | An MCP server's tool list was readable on lock day and now fails. |
| mcp-not-checked | The lock holds this MCP server's tool list, but this run did not check it. Run `verify --mcp`. |
| mcp-not-locked | This MCP server offers tools the lock does not record. Lock again with `--mcp` to track them. |

A changed link is rated by how the skill uses it: high for execute and
download, medium for instruction, low for mention. New red flags raise it, and
a change behind a commit-pinned link is always at least high, because that
content should be fixed.
