---
name: strix-catalog
description: 'Strix playbook: index of the Strix testing skills imported into ARTEX. Invoke this when choosing which strix-* skill applies to a vulnerability class, framework, protocol, cloud, or tool.'
license: Apache-2.0
---

> Index of playbooks adapted from [usestrix/strix](https://github.com/usestrix/strix) at `3ff18754375a68d5dc8a9898a169a52d39702498` (Apache-2.0). License text: `third_party/strix/LICENSE`.

# Strix playbooks in ARTEX

Pick the skill whose description matches the target. Load it before testing that class.

| Skill | Upstream | When |
| --- | --- | --- |
| `strix-aws` | `aws` | AWS cloud security testing covering IAM misconfigurations, S3 exposure, metadata abuse, and privilege escalation paths |
| `strix-azure` | `azure` | Microsoft Azure and Entra security testing covering RBAC, Privileged Identity Management, Conditional Access, service principals, managed identities, Storage SAS, Key Vault, workload escalation, and cross-plane privilege paths |
| `strix-gcp` | `gcp` | GCP cloud security testing covering IAM misconfigurations, public storage buckets, metadata abuse, and service account privilege escalation |
| `strix-kubernetes` | `kubernetes` | Kubernetes cluster security testing - RBAC, API exposure, container escapes, network policies, secrets, and supply chain |
| `strix-api-spec-testing` | `api_spec_testing` | Spec-driven API pentesting — systematically exercise every endpoint from an ingested OpenAPI/Swagger/Postman inventory for authz, injection, and business-logic flaws |
| `strix-dependency-cve-scanning` | `dependency-cve-scanning` | Supply-chain / SCA playbook — scan repository lockfiles for known dependency CVEs and report them with create_dependency_report (no dynamic PoC required) |
| `strix-npx-confusion` | `npx-confusion` | Test package and executable identity confusion in npx, npm exec, and bunx fallback, plus explicit auto-fetch runners such as pnpm/yarn dlx and deno run npm:, with runner-specific resolution analysis, registry-state controls, reporting gates, and false-positive elimination |
| `strix-source-aware-sast` | `source-aware-sast` | Practical source-aware SAST and AST playbook for opengrep, ast-grep, gitleaks, and trivy fs |
| `strix-django` | `django` | Security testing playbook for Django applications covering ORM injection, middleware gaps, auth/session flaws, and template issues |
| `strix-fastapi` | `fastapi` | Security testing playbook for FastAPI applications covering ASGI, dependency injection, and API vulnerabilities |
| `strix-nestjs` | `nestjs` | Security testing playbook for NestJS applications covering guards, pipes, decorators, module boundaries, and multi-transport auth |
| `strix-nextjs` | `nextjs` | Security testing playbook for Next.js covering App Router, Server Actions, RSC, and Edge runtime vulnerabilities |
| `strix-springboot` | `springboot` | Security testing playbook for deployed or source-available Spring Boot services, including Spring MVC/WebFlux, Spring Security, REST controllers, Actuator, Spring Data REST, Jackson serialization, SpEL, outbound clients, and session management. Use when Spring Boot runtime or configuration is confirmed; first identify the MVC/WebFlux mode, active security chains, method-security wiring, management exposure, profiles, and resolved dependency versions. Covers authentication, authorization, CSRF/CORS, Actuator exposure, path matching, DTO over-binding, validation, deserialization, SSRF, session controls, and Spring-specific configuration flaws. |
| `strix-graphql` | `graphql` | GraphQL security testing covering introspection, resolver injection, batching attacks, and authorization bypass |
| `strix-oauth` | `oauth` | OAuth 2.0 and OIDC flow security testing covering redirect manipulation, token leakage, PKCE bypass, and client misconfiguration |
| `strix-asset-discovery` | `asset-discovery` | Passive asset and attack-surface discovery via certificate transparency, TLS SAN pivoting, passive DNS, and ASN/IP enumeration to find hosts beyond subdomain brute force |
| `strix-infrastructure-lifecycle` | `infrastructure-lifecycle` | Discovery and security analysis of abandoned or ownership-drifted infrastructure trusted by software, firmware, DNS, mail, update systems, packages, scripts, telemetry, and deployed agents |
| `strix-internal-network` | `internal_network` | Internal corporate network penetration testing — host and service discovery, Active Directory infrastructure, file shares, management interfaces, credential exposure, lateral trust paths, and network segmentation |
| `strix-active-directory` | `active_directory` | Active Directory / Kerberos domain testing covering roasting, delegation abuse, AD CS (ESC1-ESC17), NTLM coercion+relay, DACL abuse, and credential dumping |
| `strix-auth0` | `auth0` | Auth0 tenant security testing covering misconfigured rules/actions, scope escalation, MFA bypass, and cross-application token confusion |
| `strix-electron-desktop-apps` | `electron-desktop-apps` | Test Electron desktop applications across renderer, preload, IPC, main-process, navigation, custom-protocol, storage, permission, and update trust boundaries; use for packaged Electron apps, ASAR review, web-to-native capability analysis, and Electron-specific exploit chains |
| `strix-firebase` | `firebase` | Firebase security testing covering Firestore, Storage rules, Realtime Database, Auth, Functions, and client-side trust issues |
| `strix-grafana-prometheus` | `grafana_prometheus` | Grafana, Prometheus, Alertmanager and exporter security testing — turning exposed observability into SSRF, credential theft, RCE, and lateral movement into the internal network |
| `strix-llm-applications` | `llm-applications` | End-to-end security testing for LLM, RAG, embedding, agent, and model-serving applications. Covers the OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10): prompt injection, sensitive disclosure, excessive agency, supply chain, data/model poisoning, unbounded consumption, misinformation, hidden context exposure, vector weaknesses, and improper output handling. Use for architecture mapping, source review, black-box testing, and complete LLM application assessments. |
| `strix-supabase` | `supabase` | Supabase security testing covering Row Level Security, PostgREST, Edge Functions, and service key exposure |
| `strix-agent-browser` | `agent_browser` | agent-browser CLI for headless Chrome via shell. Snapshot-and-ref workflow, click/fill/extract, screenshots, multi-tab, multi-session, network mocking. Pre-installed in the sandbox; invoke via exec_command. |
| `strix-ffuf` | `ffuf` | ffuf fuzzing syntax with matcher/filter strategy and non-interactive defaults. |
| `strix-httpx` | `httpx` | ProjectDiscovery httpx probing syntax, exact probe flags, and automation-safe output patterns. |
| `strix-hurl` | `hurl` | Reproducible, reviewable HTTP request chains and response assertions with Hurl for authorized multi-step security validation, vulnerable-versus-fixed regression cases, captured values, and low-rate semantic oracles |
| `strix-hypothesis` | `hypothesis` | Property-based local differential testing with Hypothesis for parsers, canonicalizers, serializers, validators, routers, and other pure functions, emphasizing explicit invariants, shrinking, reproducibility, and bounded resource use |
| `strix-katana` | `katana` | Katana crawler syntax, depth/js/known-files behavior, and stable concurrency controls. |
| `strix-naabu` | `naabu` | Naabu port-scanning syntax with host input, scan-type, verification, and rate controls. |
| `strix-nmap` | `nmap` | Canonical Nmap CLI syntax, two-pass scanning workflow, and sandbox-safe bounded scan patterns. |
| `strix-nuclei` | `nuclei` | Exact Nuclei command structure, template selection, and bounded high-throughput execution controls. |
| `strix-opengrep` | `opengrep` | Exact Opengrep CLI structure, bundled offline rules, scoped rule selection, taint mode, and automation-safe output patterns. |
| `strix-python` | `python` | Run Python through exec_command in the SDK sandbox. Use the image-baked caido_api module for Caido proxy automation from Python scripts. |
| `strix-sqlmap` | `sqlmap` | sqlmap target syntax, non-interactive execution, and common validation/enumeration workflows. |
| `strix-subfinder` | `subfinder` | Subfinder passive subdomain enumeration syntax, source controls, and pipeline-ready output patterns. |
| `strix-agentic-system-security` | `agentic-system-security` | Security testing for authorized AI agents and MCP-style tool ecosystems, covering effective authority, tool/resource/prompt inventory, confused-deputy behavior, side-effect authorization, cross-tenant isolation, executable component supply chain, shadow integrations, and repeatable safety regression |
| `strix-argument-injection` | `argument-injection` | Test shell-free command argument injection across argv builders and CLI parsers, including option smuggling, response/config-file parsing, argument-boundary reparsing, and Windows Unicode-to-ANSI Best-Fit transformations |
| `strix-authentication-jwt` | `authentication-jwt` | JWT and OIDC security testing covering token forgery, algorithm confusion, and claim manipulation |
| `strix-broken-function-level-authorization` | `broken-function-level-authorization` | BFLA testing for action-level authorization failures across endpoints, admin functions, and API operations |
| `strix-browser-security` | `browser-security` | Browser-internals security testing for browsing-context relationships, postMessage, client-side path traversal, XS-Leaks, service workers, Web Workers, navigation behavior, CSP interactions, caches, and cross-origin state machines |
| `strix-business-logic` | `business-logic` | Business logic testing for workflow bypass, state manipulation, and domain invariant violations |
| `strix-csrf` | `csrf` | CSRF testing covering token bypass, SameSite cookies, CORS misconfigurations, and state-changing request abuse |
| `strix-header-injection` | `header-injection` | HTTP header injection testing covering CRLF / response splitting, cache poisoning, Host-header confusion, cookie fixation, and proxy / forwarding header smuggling |
| `strix-http-request-smuggling` | `http-request-smuggling` | HTTP request smuggling testing covering CL.TE, TE.CL, H2.CL, H2.TE, and HTTP/2 desync techniques with practical detection and exploitation methodology |
| `strix-idor` | `idor` | IDOR/BOLA testing for object-level authorization failures and cross-account data access |
| `strix-information-disclosure` | `information-disclosure` | Information disclosure testing covering error messages, debug endpoints, metadata leakage, and source exposure |
| `strix-insecure-deserialization` | `insecure-deserialization` | Insecure deserialization testing for Java, Python, PHP, .NET, Ruby, and Node.js covering gadget chains, type confusion, and safe validation |
| `strix-insecure-file-uploads` | `insecure-file-uploads` | File upload security testing covering extension bypass, content-type manipulation, and path traversal |
| `strix-llm-prompt-injection` | `llm-prompt-injection` | Deep testing for OWASP LLM01:2026 prompt injection in LLM, RAG, multimodal, memory, and tool-using applications, including direct/indirect injection, jailbreaks, instruction smuggling, and downstream impact validation. Use llm_applications for full OWASP 2026 LLM01-LLM10 coverage. |
| `strix-mass-assignment` | `mass-assignment` | Mass assignment testing for unauthorized field binding and privilege escalation via API parameters |
| `strix-nosql-injection` | `nosql-injection` | NoSQL injection testing covering MongoDB operator injection, authentication bypass, blind extraction, GraphQL variable injection, and Redis/DynamoDB/Elasticsearch/Neo4j-specific attack surfaces |
| `strix-open-redirect` | `open-redirect` | Open redirect testing for phishing pivots, OAuth token theft, and allowlist bypass |
| `strix-path-traversal-lfi-rfi` | `path-traversal-lfi-rfi` | Path traversal and file inclusion testing for local/remote file access and code execution |
| `strix-prototype-pollution` | `prototype-pollution` | Client and server prototype pollution testing covering JavaScript object merge bugs, Node.js RCE chains, and filter bypasses |
| `strix-query-language-injection` | `query-language-injection` | Query-language injection testing for scalar search, filter, selector, and authorization inputs compiled into JSONPath, JMESPath, OData, Lucene, LDAP, Cypher, XPath, or similar expressions. Requires a per-sink four-cell balanced true/false matrix before generic spraying or no-issue closure |
| `strix-race-conditions` | `race-conditions` | Race condition testing for TOCTOU bugs, double-spend, and concurrent state manipulation |
| `strix-rce` | `rce` | RCE testing covering command injection, deserialization, template injection, and code evaluation |
| `strix-semantic-confusion` | `semantic-confusion` | Cross-component semantic confusion testing for parser differentials, normalization mismatches, email and IDNA identity drift, overloaded fields, lifecycle state drift, internal redirects, protocol translation, and validator-to-sink inconsistencies |
| `strix-sql-injection` | `sql-injection` | SQL injection testing covering union, blind, error-based, and ORM bypass techniques |
| `strix-ssrf` | `ssrf` | SSRF testing for cloud metadata access, internal service discovery, and protocol smuggling |
| `strix-ssti` | `ssti` | Server-side template injection across Jinja / Mako / Velocity / Freemarker / Thymeleaf / Twig / Handlebars / EJS / ERB with engine fingerprinting, sandbox escape, and RCE gadget chains |
| `strix-subdomain-takeover` | `subdomain-takeover` | Subdomain takeover testing for dangling DNS records and unclaimed cloud resources |
| `strix-weak-password-detection` | `weak-password-detection` | Weak password detection, credential stuffing, and brute-force testing using common passwords, system-generated credentials, and HTTP fuzzing / NSE brute-force tooling |
| `strix-xss` | `xss` | XSS and HTML injection testing covering reflected, stored, DOM-based, and normalization-dependent vectors |
| `strix-xxe` | `xxe` | XXE testing for external entity injection, file disclosure, and SSRF via XML parsers |
