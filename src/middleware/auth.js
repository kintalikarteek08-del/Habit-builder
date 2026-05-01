const jwt = require("jsonwebtoken");
const User = require("../models/User");

const COOKIE_NAME = "habit_builder_token";

function buildToken(userId) {
  return jwt.sign({ userId }, process.env.JWT_SECRET || "development-secret", {
    expiresIn: "7d"
  });
}

function setAuthCookie(res, token) {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

function clearAuthCookie(res) {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production"
  });
}

async function requireAuth(req, res, next) {
  try {
    const token = req.cookies[COOKIE_NAME];

    if (!token) {
      return res.status(401).json({ message: "Authentication required." });
    }

    const payload = jwt.verify(
      token,
      process.env.JWT_SECRET || "development-secret"
    );

    const user = await User.findById(payload.userId).select("-passwordHash");

    if (!user) {
      clearAuthCookie(res);
      return res.status(401).json({ message: "User not found." });
    }

    req.user = user;
    return next();
  } catch (error) {
    clearAuthCookie(res);
    return res.status(401).json({ message: "Session expired. Please log in." });
  }
}

module.exports = {
  COOKIE_NAME,
  buildToken,
  clearAuthCookie,
  requireAuth,
  setAuthCookie
};
