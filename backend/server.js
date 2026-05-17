const express = require("express");
const cors = require("cors");
const multer = require("multer");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const path = require("path");
const { scanCode } = require("./controllers/scanController");

const app = express();
const PORT = process.env.PORT || 5001;

app.use(helmet());
app.use(
  cors({
    origin: process.env.FRONTEND_URL || "http://localhost:3000",
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type"],
  })
);
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { error: "Too many requests. Please try again after 15 minutes." },
});

app.use("/api/", limiter);

const ALLOWED_EXTENSIONS = [
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".py",
  ".java",
  ".php",
  ".rb",
  ".go",
  ".c",
  ".cpp",
  ".cs",
  ".env",
  ".yaml",
  ".yml",
  ".json",
  ".txt",
  ".log",
  ".html",
  ".xml",
  ".sh",
  ".bash",
  ".md",
  ".sql",
];

const storage = multer.memoryStorage();
const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = file.originalname.startsWith(".")
      ? file.originalname.toLowerCase()
      : path.extname(file.originalname).toLowerCase();

    if (ALLOWED_EXTENSIONS.includes(ext)) {
      cb(null, true);
      return;
    }

    cb(new Error(`Unsupported file type: ${ext || "[no extension]"}`));
  },
});

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    mode: "rule-based",
    timestamp: new Date().toISOString(),
  });
});

app.post("/api/scan/text", scanCode);

app.post(
  "/api/scan/file",
  upload.single("file"),
  (req, res, next) => {
    if (!req.file) {
      return res.status(400).json({ error: "No file uploaded." });
    }

    req.body.code = req.file.buffer.toString("utf-8");
    req.body.fileName = req.file.originalname;
    next();
  },
  scanCode
);

app.use((err, req, res, next) => {
  console.error("[Error]", err.message);

  if (err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "File too large. Max size is 2MB." });
  }

  return res.status(500).json({ error: err.message || "Internal server error." });
});

if (process.env.NODE_ENV !== "production" && !process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`VAPT Scanner Backend running on http://localhost:${PORT}`);
    console.log(`Health check: http://localhost:${PORT}/api/health`);
  });
}

module.exports = app;
