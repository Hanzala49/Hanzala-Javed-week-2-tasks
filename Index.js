
process.on("uncaughtException", (err) => {
  console.error("ERROR:", err);
});

require("dotenv").config();
const express = require("express");
const validator = require("validator");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

const users = [];

// HTML Form
app.get("/", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>Security Test</title>
      <style>
        body { font-family: Arial; padding: 20px; max-width: 500px; margin: 0 auto; }
        input, button { margin: 5px 0; padding: 10px; width: 100%; }
        .success { color: green; font-weight: bold; }
        #result { margin-top: 10px; padding: 10px; background: #f0f0f0; }
      </style>
    </head>
    <body>
      <h1>🔒 Week 2 Security Test</h1>
      
      <h3>1️⃣ Register</h3>
      <input type="email" id="regEmail" placeholder="Email"><br>
      <input type="password" id="regPass" placeholder="Password (min 6)"><br>
      <button onclick="register()">Register</button>
      
      <h3>2️⃣ Login</h3>
      <input type="email" id="logEmail" placeholder="Email"><br>
      <input type="password" id="logPass" placeholder="Password"><br>
      <button onclick="login()">Login</button>
      <div id="loginStatus"></div>
      
      <h3>3️⃣ Dashboard</h3>
      <button onclick="dashboard()">View Dashboard</button>
      
      <div id="result"></div>

      <script>
        // REGISTER
        async function register() {
          const email = document.getElementById('regEmail').value;
          const password = document.getElementById('regPass').value;
          
          try {
            const res = await fetch('/register', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({email, password})
            });
            const data = await res.json();
            document.getElementById('result').innerHTML = '<pre>' + JSON.stringify(data, null, 2) + '</pre>';
          } catch(e) {
            alert('Error: ' + e);
          }
        }

        // LOGIN - TOKEN 
        async function login() {
          const email = document.getElementById('logEmail').value;
          const password = document.getElementById('logPass').value;
          
          try {
            const res = await fetch('/login', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({email, password})
            });
            
            const data = await res.json();
            
            // TOKEN SAVE 
            if(data.token) {
              localStorage.setItem('token', data.token);
              document.getElementById('loginStatus').innerHTML = 
                '<span class="success">✅ TOKEN SAVED!<br>Token: ' + data.token.substring(0, 30) + '...</span>';
            }
            
            document.getElementById('result').innerHTML = '<pre>' + JSON.stringify(data, null, 2) + '</pre>';
            
          } catch(e) {
            alert('Error: ' + e);
          }
        }

        // DASHBOARD
        async function dashboard() {
          const token = localStorage.getItem('token');
          
          if(!token) {
            document.getElementById('result').innerHTML = '<pre>{"error": "❌ Pehle login karo!"}</pre>';
            return;
          }
          
          try {
            const res = await fetch('/dashboard', {
              headers: {'Authorization': 'Bearer ' + token}
            });
            const data = await res.json();
            document.getElementById('result').innerHTML = '<pre>' + JSON.stringify(data, null, 2) + '</pre>';
          } catch(e) {
            alert('Error: ' + e);
          }
        }
      </script>
    </body>
    </html>
  `);
});

// API ROUTES
app.post("/register", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!validator.isEmail(email)) {
      return res.status(400).json({ error: "❌ Invalid email!" });
    }

    if (password.length < 6) {
      return res
        .status(400)
        .json({ error: "❌ Password must be 6+ characters!" });
    }

    if (users.find((u) => u.email === email)) {
      return res.status(400).json({ error: "❌ User already exists!" });
    }

    const hashed = await bcrypt.hash(password, 10);
    const user = { id: users.length + 1, email, password: hashed };
    users.push(user);

    res.json({ message: "✅ User registered!", userId: user.id });
  } catch (err) {
    res.status(500).json({ error: "❌ Server error!" });
  }
});

// LOGIN - TOKEN YAHAN BANTA HAI
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    // User dhoondo
    const user = users.find((u) => u.email === email);
    if (!user) {
      return res.status(400).json({ error: "❌ User not found!" });
    }

    // Password check 
    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(400).json({ error: "❌ Wrong password!" });
    }

    // TOKEN create
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    // TOKEN send
    res.json({
      message: "✅ Login successful!",
      token: token, // Token
    });
  } catch (err) {
    res.status(500).json({ error: "❌ Server error!" });
  }
});

// DASHBOARD
app.get("/dashboard", (req, res) => {
  try {
    const auth = req.headers.authorization;
    if (!auth) {
      return res.status(401).json({ error: "❌ No token!" });
    }

    const token = auth.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = users.find((u) => u.id === decoded.id);

    res.json({
      message: "✅ Welcome to Dashboard!",
      user: { id: user.id, email: user.email },
    });
  } catch (err) {
    res.status(403).json({ error: "❌ Invalid token!" });
  }
});

app.listen(8080, () => {
  console.log("✅ Server running on port 8080");
});
