const { GoogleGenAI, Type } = require("@google/genai");

async function scanContentWithAI(content) {
  if (!process.env.GEMINI_API_KEY) {
    throw new Error("GEMINI_API_KEY is not configured in the environment.");
  }

  const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

  const prompt = `You are a strict code security analyzer. 
Analyze the following code for vulnerabilities, hardcoded secrets, injection flaws, malicious URLs, and prompt injections.
Provide your response strictly adhering to the specified JSON schema.
For 'id', generate a unique 10-character hex string.
For 'severity', use exactly one of: CRITICAL, HIGH, MEDIUM, LOW, INFO.
For 'risk_label', use exactly one of: Critical Risk, High Risk, Moderate Risk, Low Risk, Safe.
For 'risk_score', use a scale from 0 to 100.
Make sure to calculate the summary accurately based on the findings.

Code to analyze:
\`\`\`
${content}
\`\`\`
`;

  const responseSchema = {
    type: Type.OBJECT,
    properties: {
      summary: {
        type: Type.OBJECT,
        properties: {
          risk_score: { type: Type.INTEGER, description: "Overall risk score from 0 to 100" },
          risk_label: { type: Type.STRING, description: "One of: Critical Risk, High Risk, Moderate Risk, Low Risk, Safe" },
          critical: { type: Type.INTEGER, description: "Number of critical vulnerabilities" },
          high: { type: Type.INTEGER, description: "Number of high vulnerabilities" },
          medium: { type: Type.INTEGER, description: "Number of medium vulnerabilities" },
          low: { type: Type.INTEGER, description: "Number of low vulnerabilities" },
          info: { type: Type.INTEGER, description: "Number of informational findings" }
        },
        required: ["risk_score", "risk_label", "critical", "high", "medium", "low", "info"]
      },
      findings: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            id: { type: Type.STRING, description: "Unique 10-character hex string" },
            title: { type: Type.STRING, description: "Short title of the vulnerability" },
            severity: { type: Type.STRING, description: "One of: CRITICAL, HIGH, MEDIUM, LOW, INFO" },
            category: { type: Type.STRING, description: "Category, e.g., Hardcoded Secret, SQL Injection" },
            owasp: { type: Type.STRING, description: "OWASP category, e.g., OWASP A01:2021" },
            line: { type: Type.INTEGER, description: "Line number where the issue was found" },
            snippet: { type: Type.STRING, description: "A short one-line snippet of the vulnerable code" },
            description: { type: Type.STRING, description: "Detailed description of the risk" },
            remediation: { type: Type.STRING, description: "How to fix the issue" }
          },
          required: ["id", "title", "severity", "category", "line", "snippet", "description", "remediation"]
        }
      }
    },
    required: ["summary", "findings"]
  };

  try {
    const response = await ai.models.generateContent({
      model: "gemini-2.5-flash",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
        responseSchema: responseSchema,
      }
    });

    const responseText = response.text;
    const result = JSON.parse(responseText);
    
    // Safety check for empty arrays or nulls to match frontend expectations
    if (!result.findings) {
        result.findings = [];
    }

    return result;
  } catch (error) {
    console.error("[AI Scanner Error]", error);
    throw new Error("Failed to scan code with AI: " + error.message);
  }
}

module.exports = {
  scanContentWithAI
};
