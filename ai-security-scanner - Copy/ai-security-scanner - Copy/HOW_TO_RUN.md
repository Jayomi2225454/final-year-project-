# How to Run the AI Security Scanner

Follow these instructions to set up and run the application on any PC or Laptop. The application consists of a **Frontend** (React/Vite) and a **Backend** (Python/FastAPI).

## Prerequisites
Before you begin, ensure you have the following installed on your machine:
* **Node.js** (v18 or higher recommended) - For the frontend
* **Python** (v3.10 or higher recommended) - For the backend
* **Git** (optional, for cloning the repository)

---

## 1. Backend Setup (Python API)

The backend handles the AI-powered scanning and requires a Python virtual environment.

**Step 1: Open a terminal and navigate to the backend folder**
```bash
cd path/to/ai-security-scanner/backend
```

**Step 2: Create a virtual environment**
* **Mac/Linux:**
  ```bash
  python3 -m venv venv
  ```
* **Windows:**
  ```cmd
  python -m venv venv
  ```

**Step 3: Activate the virtual environment**
* **Mac/Linux:**
  ```bash
  source venv/bin/activate
  ```
* **Windows:**
  ```cmd
  venv\Scripts\activate
  ```

**Step 4: Install Dependencies**
```bash
pip install -r requirements.txt
```
*(Note: If you encounter an error with `pydantic` and `google-cloud-aiplatform`, open `requirements.txt` and change `pydantic==2.5.0` to `pydantic>=2.9.0`, then run the install command again).*

**Step 5: Configure Environment Variables**
The backend expects Gemini configuration for the AI features.
1. Copy the `.env.example` file and rename it to `.env`.
   * **Mac/Linux:** `cp .env.example .env`
   * **Windows:** `copy .env.example .env`
2. Open `.env` in a text editor and fill in your details:
   * `GEMINI_API_KEY=your-gemini-api-key`
   * `GEMINI_MODEL=gemini-2.0-flash-exp`
   * `ALLOWED_ORIGINS=["http://localhost:5173"]`

If you leave `GEMINI_API_KEY` empty, the backend can still start, but LLM-powered
findings will fall back and only rule-based detections will be reliable.

**Step 6: Start the Backend Server**
```bash
uvicorn app.main:app --reload --port 8000
```
The backend API will now be running at: `http://localhost:8000`

---

## 2. Frontend Setup (React/Vite)

The frontend is the graphical interface for the scanner. Open a **new, separate terminal window** (keep the backend running in the first one).

**Step 1: Navigate to the frontend folder**
```bash
cd path/to/ai-security-scanner/frontend
```

**Step 2: Install Node Dependencies**
```bash
npm install
```
*(If you encounter dependency tree conflicts, run `npm install --legacy-peer-deps` instead).*

**Step 3: Start the Frontend Development Server**
```bash
npm run dev
```
*(If you get a "Permission denied" error for vite on Mac/Linux, run `chmod +x node_modules/.bin/vite` and try again).*

The frontend will now be running. The terminal will output a URL, typically: `http://localhost:5173/`

---

## Summary of Daily Usage

Once you have done the initial setup (installing dependencies and creating the `.env` file), you only need to do this every time you want to start the app:

**Terminal 1 (Backend):**
```bash
cd backend
source venv/bin/activate  # (Use venv\Scripts\activate on Windows)
uvicorn app.main:app --reload --port 8000
```

**Terminal 2 (Frontend):**
```bash
cd frontend
npm run dev
```
