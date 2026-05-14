const { scanContentWithAI } = require("../lib/aiScanner");

function validatePayload(code) {
  if (!code || !code.trim()) {
    return "No code or text provided for scanning.";
  }

  if (code.length > 50000) {
    return "Content too large. Please limit to 50,000 characters.";
  }

  return null;
}

async function scanCode(req, res) {
  const { code = "" } = req.body;
  const validationError = validatePayload(code);

  if (validationError) {
    const statusCode = validationError.includes("too large") ? 413 : 400;
    return res.status(statusCode).json({ error: validationError });
  }

  try {
    const result = await scanContentWithAI(code);
    return res.status(200).json({
      success: true,
      mode: "ai-prediction",
      data: result,
    });
  } catch (error) {
    console.error("[Scan Error]", error);
    return res.status(500).json({
      error: "Scan failed: " + (error.message || "Unknown error."),
    });
  }
}

module.exports = { scanCode };
