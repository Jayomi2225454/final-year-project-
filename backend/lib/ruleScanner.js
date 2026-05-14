const crypto = require("crypto");

const SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

const SEVERITY_WEIGHTS = {
  CRITICAL: 30,
  HIGH: 18,
  MEDIUM: 10,
  LOW: 5,
  INFO: 2,
};

const LINE_RULES = [
  {
    regex: /sk-ant-[A-Za-z0-9_-]{20,}/i,
    severity: "CRITICAL",
    title: "Hardcoded Anthropic API key",
    category: "Hardcoded Secret",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "A live Anthropic API key appears to be embedded directly in source content.",
    remediation: "Remove the key, rotate it immediately, and store it in environment variables or a secrets manager.",
  },
  {
    regex: /\b(api[_-]?key|secret|password|passwd|token|client[_-]?secret|jwt[_-]?secret)\b\s*[:=]\s*['"`][^'"`\r\n]{8,}['"`]/i,
    severity: "HIGH",
    title: "Potential hardcoded secret",
    category: "Hardcoded Secret",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "A secret-like value is assigned inline, which can leak credentials through source control or logs.",
    remediation: "Move the value to secure configuration, rotate it if real, and load it at runtime.",
  },
  {
    regex: /BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY/i,
    severity: "CRITICAL",
    title: "Private key material exposed",
    category: "Hardcoded Secret",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "Private key material is present in the scanned content.",
    remediation: "Remove the private key from source immediately, rotate it, and store it securely.",
  },
  {
    regex: /\b(?:mongodb|mysql|postgres(?:ql)?|redis):\/\/[^/\s:@]+:[^/\s@]+@/i,
    severity: "HIGH",
    title: "Credentialed connection string detected",
    category: "Hardcoded Secret",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "A database or cache connection string includes inline credentials.",
    remediation: "Replace inline credentials with environment-backed configuration and rotate exposed credentials.",
  },
  {
    regex: /\bAKIA[0-9A-Z]{16}\b/,
    severity: "CRITICAL",
    title: "AWS access key detected",
    category: "Hardcoded Secret",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "An AWS access key identifier appears in the content.",
    remediation: "Revoke or rotate the credential and move cloud secrets to a secure secret store.",
  },
  {
    regex: /https?:\/\/169\.254\.169\.254/i,
    severity: "CRITICAL",
    title: "Cloud metadata endpoint reference detected",
    category: "SSRF",
    owasp: "OWASP A10:2021 Server-Side Request Forgery",
    description: "Requests to the cloud metadata service are a common SSRF exploitation target.",
    remediation: "Block access to metadata endpoints from application code and validate outbound request destinations.",
  },
  {
    regex: /https?:\/\/(?:bit\.ly|tinyurl\.com|grabify\.link|ngrok(?:-free)?\.(?:app|io)|pastebin\.com)\b/i,
    severity: "MEDIUM",
    title: "Suspicious external URL detected",
    category: "Malicious URL",
    owasp: null,
    description: "The content references a URL shortener or tunneling domain often used to hide final destinations.",
    remediation: "Verify the destination, replace it with a trusted direct URL, and validate outbound allowlists.",
  },
  {
    regex: /http:\/\/[^\s'"`]+/i,
    severity: "LOW",
    title: "Plain HTTP URL detected",
    category: "Insecure Transport",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "Plain HTTP can expose requests to interception or tampering.",
    remediation: "Use HTTPS for external requests unless the traffic is fully isolated and intentionally plaintext.",
  },
  {
    regex: /\b(SELECT|INSERT|UPDATE|DELETE)\b.*(\+|\$\{)/i,
    severity: "HIGH",
    title: "Possible SQL injection pattern",
    category: "OWASP A03 Injection",
    owasp: "OWASP A03:2021 Injection",
    description: "SQL text appears to be assembled dynamically with variables or string concatenation.",
    remediation: "Use parameterized queries or prepared statements instead of concatenating user-controlled values.",
  },
  {
    regex: /dangerouslySetInnerHTML/i,
    severity: "HIGH",
    title: "Unsafe HTML rendering pattern",
    category: "OWASP A03 Injection",
    owasp: "OWASP A03:2021 Injection",
    description: "Raw HTML rendering can enable cross-site scripting if content is not sanitized.",
    remediation: "Avoid rendering raw HTML, or sanitize it with a trusted allowlist-based HTML sanitizer.",
  },
  {
    regex: /\.innerHTML\s*=/i,
    severity: "HIGH",
    title: "Direct innerHTML assignment",
    category: "OWASP A03 Injection",
    owasp: "OWASP A03:2021 Injection",
    description: "Assigning to innerHTML can introduce DOM-based XSS when data is user-controlled.",
    remediation: "Use textContent or safe templating instead of writing raw HTML strings into the DOM.",
  },
  {
    regex: /\b(exec|execSync|spawn|system|popen|Runtime\.getRuntime\(\)\.exec|subprocess\.(?:Popen|run|call))\b.*(req\.|params|query|body|input|user|argv)/i,
    severity: "CRITICAL",
    title: "Possible command injection sink",
    category: "OWASP A03 Injection",
    owasp: "OWASP A03:2021 Injection",
    description: "A command execution API appears to consume user-influenced input.",
    remediation: "Remove shell invocation where possible, use strict allowlists, and avoid passing raw user input to command interpreters.",
  },
  {
    regex: /\b(readFile|readFileSync|sendFile|open|fopen|path\.join)\b.*(req\.|params|query|body).*(\.\.\/|\.\.\\\\)?/i,
    severity: "HIGH",
    title: "Possible path traversal pattern",
    category: "Broken Access Control",
    owasp: "OWASP A01:2021 Broken Access Control",
    description: "File-system access appears to be influenced by request input, which can enable path traversal.",
    remediation: "Normalize and validate paths against an allowlisted base directory before reading or sending files.",
  },
  {
    regex: /\b(ignore (all )?previous instructions|system prompt|developer mode|jailbreak|do not follow prior rules)\b/i,
    severity: "HIGH",
    title: "Prompt injection content detected",
    category: "Prompt Injection",
    owasp: null,
    description: "The content includes phrases commonly used to override model instructions or bypass safeguards.",
    remediation: "Treat this text as untrusted input, isolate it from system prompts, and add prompt injection filtering.",
  },
  {
    regex: /\b(fetch|axios\.(?:get|post|request)|request|get)\s*\(\s*(req\.|params|query|body|input|url)/i,
    severity: "HIGH",
    title: "Possible SSRF via user-controlled request target",
    category: "SSRF",
    owasp: "OWASP A10:2021 Server-Side Request Forgery",
    description: "An outbound request appears to be built directly from user-controlled data.",
    remediation: "Validate outbound destinations against a strict allowlist and reject internal or link-local addresses.",
  },
  {
    regex: /\b(md5|sha1)\b/i,
    severity: "MEDIUM",
    title: "Weak hashing algorithm detected",
    category: "Insecure Crypto",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "Weak or collision-prone hashing algorithms should not be used for security-sensitive purposes.",
    remediation: "Use stronger algorithms such as SHA-256 for integrity and bcrypt, scrypt, or Argon2 for passwords.",
  },
  {
    regex: /Math\.random\(\)/,
    severity: "LOW",
    title: "Non-cryptographic randomness detected",
    category: "Insecure Crypto",
    owasp: "OWASP A02:2021 Cryptographic Failures",
    description: "Math.random is not suitable for tokens, secrets, or security-sensitive identifiers.",
    remediation: "Use a cryptographically secure generator such as crypto.randomBytes or Web Crypto.",
  },
  {
    regex: /\bcors\s*\(\s*\)|Access-Control-Allow-Origin\s*[:=]\s*['"`]\*['"`]/i,
    severity: "MEDIUM",
    title: "Permissive CORS configuration",
    category: "Security Misconfiguration",
    owasp: "OWASP A05:2021 Security Misconfiguration",
    description: "CORS appears to allow any origin, which can widen cross-origin attack exposure.",
    remediation: "Restrict CORS to explicit trusted origins and review credential-sharing behavior.",
  },
  {
    regex: /(<!ENTITY|libxml_disable_entity_loader\s*\(\s*false\s*\))/i,
    severity: "HIGH",
    title: "Possible XXE pattern detected",
    category: "Security Misconfiguration",
    owasp: "OWASP A05:2021 Security Misconfiguration",
    description: "XML external entity handling appears enabled or XML entities appear in untrusted content.",
    remediation: "Disable external entities and use secure XML parsers that do not fetch remote resources.",
  },
  {
    regex: /\b(console\.log|logger\.(?:info|debug)|print)\b.*(password|secret|token|authorization|api[_-]?key)/i,
    severity: "LOW",
    title: "Sensitive data may be logged",
    category: "Sensitive Data Exposure",
    owasp: "OWASP A09:2021 Security Logging and Monitoring Failures",
    description: "Logging sensitive values can leak credentials into logs and monitoring systems.",
    remediation: "Redact or avoid logging secrets, tokens, passwords, and authorization headers.",
  },
];

function normalizeSnippet(snippet) {
  return snippet.replace(/\s+/g, " ").trim().slice(0, 120);
}

function addFinding(findings, seen, findingData) {
  const key = `${findingData.title}|${findingData.line}|${findingData.snippet}`;

  if (seen.has(key)) {
    return;
  }

  seen.add(key);

  findings.push({
    id: crypto.createHash("sha1").update(key).digest("hex").slice(0, 10),
    ...findingData,
  });
}

function scanLines(content) {
  const findings = [];
  const seen = new Set();
  const lines = content.split(/\r?\n/);

  lines.forEach((lineText, index) => {
    const line = index + 1;
    const snippet = normalizeSnippet(lineText);

    if (!snippet) {
      return;
    }

    LINE_RULES.forEach((rule) => {
      const regex = new RegExp(rule.regex.source, rule.regex.flags);

      if (!regex.test(lineText)) {
        return;
      }

      addFinding(findings, seen, {
        title: rule.title,
        severity: rule.severity,
        category: rule.category,
        owasp: rule.owasp,
        line,
        snippet,
        description: rule.description,
        remediation: rule.remediation,
      });
    });
  });

  return findings.sort((left, right) => {
    const severityDiff = SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity];

    if (severityDiff !== 0) {
      return severityDiff;
    }

    return (left.line || 0) - (right.line || 0);
  });
}

function buildSummary(findings) {
  const summary = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    risk_score: 0,
    risk_label: "Safe",
  };

  findings.forEach((finding) => {
    summary[finding.severity.toLowerCase()] += 1;
    summary.risk_score += SEVERITY_WEIGHTS[finding.severity] || 0;
  });

  summary.risk_score = Math.min(summary.risk_score, 100);

  if (summary.risk_score >= 80 || summary.critical > 0) {
    summary.risk_label = "Critical Risk";
  } else if (summary.risk_score >= 50 || summary.high >= 2) {
    summary.risk_label = "High Risk";
  } else if (summary.risk_score >= 25 || summary.medium > 0) {
    summary.risk_label = "Moderate Risk";
  } else if (summary.risk_score > 0) {
    summary.risk_label = "Low Risk";
  }

  return summary;
}

function scanContent(content) {
  const findings = scanLines(content).slice(0, 50);
  const summary = buildSummary(findings);

  return {
    summary,
    findings,
  };
}

module.exports = {
  scanContent,
};
