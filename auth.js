const jwt = require("jsonwebtoken");

function requireAuth(req, res, next) {
  const token = req.header("X-Auth"); //  custom header required by your lab
  if (!token) return res.status(401).json({ error: "Missing X-Auth header" });

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload; // { id, username, role }
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid/expired token" });
  }
}

module.exports = { requireAuth };
