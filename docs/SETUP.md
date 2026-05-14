# Project Setup and Troubleshooting Guide

This document explains the previous issues that prevented the project from running and provides step-by-step instructions on how to start the VAPT Security Scanner project.

## 🚀 How to Run the Project

You will need two terminal windows to run both the backend server and the frontend application simultaneously.

### Step 1: Install Dependencies (First Time Only)
*If you have already run `npm install` previously, you can skip this step.*

Open a terminal in the root of the project (`Final year project`) and install the frontend dependencies:
```bash
npm install
```

Then, navigate to the backend directory and install its dependencies:
```bash
cd backend
npm install
```

### Step 2: Configure the Environment Variables
The newly integrated AI dynamic scanner requires a Gemini API Key to function.

1. Navigate to the `backend` directory.
2. Open the `.env` file. (If it doesn't exist, create it by copying `.env.example`).
3. Add your free Google Gemini API Key:
```env
PORT=5001
FRONTEND_URL=http://localhost:3000
### Step 3: Start the Backend Server
Open a terminal in the root of the project and run:
```bash
cd backend
npm start
```
*You should see a message saying "VAPT Scanner Backend running on http://localhost:5001".*

### Step 4: Start the Frontend Application
Open a **new** terminal in the root of the project (`Final year project`) and run:
```bash
npm run dev
```
*You should see a message saying the Vite server is ready.*

### Step 5: Open the Application
Open your web browser and go to:
**http://localhost:3000**

The VAPT Security Scanner should now be fully loaded and ready to scan files and code!
