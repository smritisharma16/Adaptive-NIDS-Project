const User = require('../models/user');
const { signJwt } = require('../middleware/auth');

/**
 * POST /api/v1/auth/login
 * Authenticate user with email/username and password and return JWT
 */
const login = async (req, res, next) => {
  try {
    const { email, username, password } = req.body || {};
    const identifier = (email || username || '').toString().trim().toLowerCase();

    if (!identifier || typeof password !== 'string' || password.length === 0) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Email (or username) and password are required'
        }
      });
    }

    const user = await User.findOne({
      $or: [{ email: identifier }, { username: identifier }]
    });

    if (!user || !user.verifyPassword(password)) {
      return res.status(401).json({
        success: false,
        error: {
          code: 'INVALID_CREDENTIALS',
          message: 'Invalid credentials'
        }
      });
    }

    user.last_login = new Date();
    await user.save();

    const token = signJwt({
      sub: user._id.toString(),
      email: user.email,
      username: user.username,
      role: user.role
    });

    return res.json({
      success: true,
      data: {
        token,
        user: {
          id: user._id,
          username: user.username,
          email: user.email,
          role: user.role,
          last_login: user.last_login
        }
      },
      message: 'Login successful'
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * GET /api/v1/auth/me
 * Return authenticated user details
 */
const getProfile = async (req, res, next) => {
  try {
    const user = await User.findById(req.user.id).select('-password_hash').lean();
    if (!user) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'NOT_FOUND',
          message: 'User not found'
        }
      });
    }

    return res.json({
      success: true,
      data: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        last_login: user.last_login
      }
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * POST /api/v1/auth/logout
 */
const logout = (req, res) => {
  res.json({
    success: true,
    data: { logged_out: true },
    message: 'Session terminated'
  });
};

module.exports = {
  login,
  getProfile,
  logout
};
