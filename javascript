import express from "express";
import jwt from "jsonwebtoken";
import bodyParser from "body-parser";

const app = express();
app.use(bodyParser.json());

const SECRET_KEY = "nimbus_secret_key_role_based"; // Secret for JWT signing

// ---------------------- SAMPLE USERS ----------------------
const users = [
  { username: "admin", password: "admin123", role: "Admin" },
  { username: "mod", password: "mod123", role: "Moderator" },
  { username: "user", password: "user123", role: "User" },
];

// ---------------------- LOGIN ROUTE ----------------------
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const foundUser = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!foundUser) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  // Sign JWT with username + role
  const token = jwt.sign(
    { username: foundUser.username, role: foundUser.role },
    SECRET_KEY,
    { expiresIn: "1h" }
  );

  res.json({
    message: "Login successful",
    token,
    role: foundUser.role,
  });
});

// ---------------------- VERIFY TOKEN MIDDLEWARE ----------------------
const verifyToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  if (!authHeader)
    return res.status(401).json({ message: "No token provided" });

  const token = authHeader.split(" ")[1];
  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err)
      return res.status(403).json({ message: "Invalid or expired token" });

    req.user = decoded;
    next();
  });
};

// ---------------------- ROLE-BASED AUTHORIZATION MIDDLEWARE ----------------------
const authorizeRoles = (...allowedRoles) => {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: `Access denied: ${req.user.role} not authorized` });
    }
    next();
  };
};

// ---------------------- PROTECTED ROUTES ----------------------

// Admin-only route
app.get("/admin/dashboard", verifyToken, authorizeRoles("Admin"), (req, res) => {
  res.json({
    message: "Welcome to the Admin Dashboard!",
    user: req.user.username,
    role: req.user.role,
  });
});

// Moderator-only route
app.get(
  "/moderator/manage",
  verifyToken,
  authorizeRoles("Admin", "Moderator"),
  (req, res) => {
    res.json({
      message: "Moderator management area accessed.",
      user: req.user.username,
      role: req.user.role,
    });
  }
);

// General User route
app.get(
  "/user/profile",
  verifyToken,
  authorizeRoles("Admin", "Moderator", "User"),
  (req, res) => {
    res.json({
      message: "Welcome to your user profile!",
      user: req.user.username,
      role: req.user.role,
    });
  }
);

// ---------------------- DEFAULT ROUTE ----------------------
app.get("/", (req, res) => {
  res.send("Public route — no authentication required.");
});

// ---------------------- START SERVER ----------------------
const PORT = 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
