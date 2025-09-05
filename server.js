// server.js - Main Express Server
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const winston = require('winston');
const { body, validationResult, param } = require('express-validator');
require('dotenv').config();

const app = express();

// Logging setup
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'logs/error.log', level: 'error' }),
    new winston.transports.File({ filename: 'logs/combined.log' }),
    new winston.transports.Console()
  ]
});

// Security middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP'
});
app.use(limiter);

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Database connection
const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'gensafe',
  charset: 'utf8mb4'
});

// Connect to database
db.connect((err) => {
  if (err) {
    logger.error('Database connection failed:', err);
    process.exit(1);
  }
  logger.info('Connected to MySQL database');
});

// JWT middleware for protected routes
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key', (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Error handling middleware
const handleError = (err, req, res, next) => {
  logger.error('Server error:', err);
  res.status(500).json({ 
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? err.message : 'Something went wrong'
  });
};

// Validation error handler
const handleValidationErrors = (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ 
      error: 'Validation failed', 
      details: errors.array() 
    });
  }
  next();
};

// ==================== AUTHENTICATION ROUTES ====================

// Register user
app.post('/api/auth/register', [
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 6 }),
  body('fullName').trim().isLength({ min: 2 }),
  body('role').isIn(['student', 'parent', 'teacher', 'admin']),
  body('schoolName').optional().trim(),
  body('grade').optional().isInt({ min: 1, max: 12 })
], handleValidationErrors, async (req, res) => {
  try {
    const { email, password, fullName, role, schoolName, grade, phoneNumber } = req.body;
    
    // Check if user exists
    db.query('SELECT id FROM users WHERE email = ?', [email], async (err, results) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      
      if (results.length > 0) {
        return res.status(400).json({ error: 'Email already registered' });
      }
      
      // Hash password
      const hashedPassword = await bcrypt.hash(password, 12);
      
      // Insert new user
      const userData = {
        email,
        password: hashedPassword,
        full_name: fullName,
        role,
        school_name: schoolName || null,
        grade: grade || null,
        phone_number: phoneNumber || null,
        is_active: true,
        created_at: new Date()
      };
      
      db.query('INSERT INTO users SET ?', userData, (err, result) => {
        if (err) {
          logger.error('User registration failed:', err);
          return res.status(500).json({ error: 'Registration failed' });
        }
        
        // Generate JWT token
        const token = jwt.sign(
          { id: result.insertId, email, role },
          process.env.JWT_SECRET || 'your-secret-key',
          { expiresIn: '24h' }
        );
        
        res.status(201).json({
          message: 'User registered successfully',
          token,
          user: { id: result.insertId, email, fullName, role }
        });
      });
    });
  } catch (error) {
    logger.error('Registration error:', error);
    res.status(500).json({ error: 'Registration failed' });
  }
});

// Login user
app.post('/api/auth/login', [
  body('email').isEmail().normalizeEmail(),
  body('password').exists()
], handleValidationErrors, (req, res) => {
  const { email, password } = req.body;
  
  db.query('SELECT * FROM users WHERE email = ? AND is_active = 1', [email], async (err, results) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    
    if (results.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const user = results[0];
    
    // Verify password
    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Update last login
    db.query('UPDATE users SET last_login = NOW() WHERE id = ?', [user.id]);
    
    // Generate JWT token
    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '24h' }
    );
    
    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name,
        role: user.role,
        schoolName: user.school_name
      }
    });
  });
});

// ==================== USER MANAGEMENT ROUTES ====================

// Get user profile
app.get('/api/user/profile', authenticateToken, (req, res) => {
  db.query('SELECT id, email, full_name, role, school_name, grade, phone_number, created_at FROM users WHERE id = ?', 
    [req.user.id], (err, results) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      
      if (results.length === 0) {
        return res.status(404).json({ error: 'User not found' });
      }
      
      res.json({ user: results[0] });
    });
});

// Update user profile
app.put('/api/user/profile', authenticateToken, [
  body('fullName').optional().trim().isLength({ min: 2 }),
  body('schoolName').optional().trim(),
  body('grade').optional().isInt({ min: 1, max: 12 }),
  body('phoneNumber').optional().trim()
], handleValidationErrors, (req, res) => {
  const { fullName, schoolName, grade, phoneNumber } = req.body;
  
  const updateData = {
    full_name: fullName,
    school_name: schoolName,
    grade: grade,
    phone_number: phoneNumber,
    updated_at: new Date()
  };
  
  db.query('UPDATE users SET ? WHERE id = ?', [updateData, req.user.id], (err, result) => {
    if (err) {
      logger.error('Profile update failed:', err);
      return res.status(500).json({ error: 'Update failed' });
    }
    
    res.json({ message: 'Profile updated successfully' });
  });
});

// ==================== DRILL MANAGEMENT ROUTES ====================

// Start a new drill
app.post('/api/drills/start', authenticateToken, [
  body('drillType').isIn(['earthquake', 'fire', 'flood', 'lockdown']),
  body('location').optional().trim()
], handleValidationErrors, (req, res) => {
  const { drillType, location } = req.body;
  
  const drillData = {
    user_id: req.user.id,
    drill_type: drillType,
    location: location || 'Unknown',
    start_time: new Date(),
    status: 'in_progress'
  };
  
  db.query('INSERT INTO drills SET ?', drillData, (err, result) => {
    if (err) {
      logger.error('Drill start failed:', err);
      return res.status(500).json({ error: 'Failed to start drill' });
    }
    
    res.status(201).json({
      message: 'Drill started successfully',
      drillId: result.insertId,
      startTime: drillData.start_time
    });
  });
});

// Complete a drill
app.put('/api/drills/:id/complete', authenticateToken, [
  param('id').isInt(),
  body('completionTime').isInt({ min: 1 }),
  body('feedback').optional().trim()
], handleValidationErrors, (req, res) => {
  const { completionTime, feedback } = req.body;
  const drillId = req.params.id;
  
  // Verify drill belongs to user
  db.query('SELECT id FROM drills WHERE id = ? AND user_id = ? AND status = "in_progress"', 
    [drillId, req.user.id], (err, results) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      
      if (results.length === 0) {
        return res.status(404).json({ error: 'Drill not found or already completed' });
      }
      
      const updateData = {
        end_time: new Date(),
        completion_time_seconds: completionTime,
        feedback: feedback || null,
        status: 'completed'
      };
      
      db.query('UPDATE drills SET ? WHERE id = ?', [updateData, drillId], (err, result) => {
        if (err) {
          logger.error('Drill completion failed:', err);
          return res.status(500).json({ error: 'Failed to complete drill' });
        }
        
        res.json({ message: 'Drill completed successfully' });
      });
    });
});

// Get user's drill history
app.get('/api/drills/history', authenticateToken, (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  const offset = (page - 1) * limit;
  
  db.query(`
    SELECT id, drill_type, location, start_time, end_time, completion_time_seconds, status, feedback
    FROM drills 
    WHERE user_id = ? 
    ORDER BY start_time DESC 
    LIMIT ? OFFSET ?
  `, [req.user.id, limit, offset], (err, results) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    
    // Get total count
    db.query('SELECT COUNT(*) as total FROM drills WHERE user_id = ?', [req.user.id], (err, countResult) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      
      res.json({
        drills: results,
        pagination: {
          page,
          limit,
          total: countResult[0].total,
          pages: Math.ceil(countResult[0].total / limit)
        }
      });
    });
  });
});

// ==================== RISK ASSESSMENT ROUTES ====================

// Submit risk assessment
app.post('/api/risk/assess', authenticateToken, [
  body('location').trim().isLength({ min: 2 }),
  body('weatherConditions').trim().isLength({ min: 5 }),
  body('observations').optional().trim()
], handleValidationErrors, (req, res) => {
  const { location, weatherConditions, observations } = req.body;
  
  // Simple risk calculation algorithm
  const calculateRisk = (conditions) => {
    const text = conditions.toLowerCase();
    let riskScore = 0;
    let riskLevel = 'LOW';
    let recommendations = [];
    
    // High risk indicators
    if (/(heavy|torrential|rising|surge|overflow|flood|storm|cyclone|hurricane|tornado|severe)/i.test(text)) {
      riskScore = 80 + Math.random() * 20;
      riskLevel = 'HIGH';
      recommendations = [
        'Prepare evacuation plan immediately',
        'Ensure emergency kit is ready',
        'Monitor weather updates closely',
        'Inform family members of situation'
      ];
    } 
    // Medium risk indicators
    else if (/(moderate|windy|rain|showers|hot|heat|gusty|cloudy)/i.test(text)) {
      riskScore = 40 + Math.random() * 30;
      riskLevel = 'MEDIUM';
      recommendations = [
        'Monitor conditions closely',
        'Check emergency supplies',
        'Stay informed through official channels',
        'Prepare for potential escalation'
      ];
    }
    // Low risk
    else {
      riskScore = Math.random() * 30;
      riskLevel = 'LOW';
      recommendations = [
        'Continue normal activities',
        'Stay weather aware',
        'Keep emergency contacts updated'
      ];
    }
    
    return { riskScore: Math.round(riskScore), riskLevel, recommendations };
  };
  
  const assessment = calculateRisk(weatherConditions);
  
  const assessmentData = {
    user_id: req.user.id,
    location,
    weather_conditions: weatherConditions,
    observations: observations || null,
    risk_score: assessment.riskScore,
    risk_level: assessment.riskLevel,
    recommendations: JSON.stringify(assessment.recommendations),
    created_at: new Date()
  };
  
  db.query('INSERT INTO risk_assessments SET ?', assessmentData, (err, result) => {
    if (err) {
      logger.error('Risk assessment failed:', err);
      return res.status(500).json({ error: 'Assessment failed' });
    }
    
    res.status(201).json({
      message: 'Risk assessment completed',
      assessment: {
        id: result.insertId,
        riskLevel: assessment.riskLevel,
        riskScore: assessment.riskScore,
        recommendations: assessment.recommendations
      }
    });
  });
});

// Get risk assessment history
app.get('/api/risk/history', authenticateToken, (req, res) => {
  db.query(`
    SELECT id, location, weather_conditions, risk_level, risk_score, recommendations, created_at
    FROM risk_assessments 
    WHERE user_id = ? 
    ORDER BY created_at DESC 
    LIMIT 20
  `, [req.user.id], (err, results) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    
    // Parse recommendations JSON
    const assessments = results.map(assessment => ({
      ...assessment,
      recommendations: JSON.parse(assessment.recommendations || '[]')
    }));
    
    res.json({ assessments });
  });
});

// ==================== STATISTICS ROUTES ====================

// Get dashboard statistics
app.get('/api/stats/dashboard', (req, res) => {
  const queries = [
    'SELECT COUNT(*) as teachers FROM users WHERE role = "teacher" AND is_active = 1',
    'SELECT COUNT(*) as parents FROM users WHERE role = "parent" AND is_active = 1',
    'SELECT COUNT(*) as students FROM users WHERE role = "student" AND is_active = 1',
    'SELECT COUNT(*) as total_drills FROM drills WHERE MONTH(start_time) = MONTH(NOW())',
    'SELECT COUNT(*) as active_users FROM users WHERE is_active = 1',
    'SELECT drill_type, COUNT(*) as count FROM drills WHERE status = "completed" GROUP BY drill_type'
  ];
  
  Promise.all(queries.map(query => 
    new Promise((resolve, reject) => {
      db.query(query, (err, results) => {
        if (err) reject(err);
        else resolve(results);
      });
    })
  )).then(results => {
    const [teachers, parents, students, drills, activeUsers, drillTypes] = results;
    
    res.json({
      users: {
        teachers: teachers[0].teachers,
        parents: parents[0].parents,
        students: students[0].students,
        total: activeUsers[0].active_users
      },
      drills: {
        thisMonth: drills[0].total_drills,
        byType: drillTypes
      }
    });
  }).catch(err => {
    logger.error('Stats query failed:', err);
    res.status(500).json({ error: 'Failed to fetch statistics' });
  });
});

// ==================== EMERGENCY CONTACTS ROUTES ====================

// Add emergency contact
app.post('/api/emergency-contacts', authenticateToken, [
  body('name').trim().isLength({ min: 2 }),
  body('phone').trim().isLength({ min: 10 }),
  body('relationship').trim().isLength({ min: 2 }),
  body('isPrimary').isBoolean()
], handleValidationErrors, (req, res) => {
  const { name, phone, relationship, isPrimary } = req.body;
  
  // If this is primary, unset others
  const handlePrimary = isPrimary ? 
    new Promise((resolve, reject) => {
      db.query('UPDATE emergency_contacts SET is_primary = 0 WHERE user_id = ?', [req.user.id], (err) => {
        if (err) reject(err);
        else resolve();
      });
    }) : Promise.resolve();
  
  handlePrimary.then(() => {
    const contactData = {
      user_id: req.user.id,
      name,
      phone,
      relationship,
      is_primary: isPrimary,
      created_at: new Date()
    };
    
    db.query('INSERT INTO emergency_contacts SET ?', contactData, (err, result) => {
      if (err) {
        logger.error('Emergency contact add failed:', err);
        return res.status(500).json({ error: 'Failed to add contact' });
      }
      
      res.status(201).json({
        message: 'Emergency contact added successfully',
        contactId: result.insertId
      });
    });
  }).catch(err => {
    logger.error('Primary contact update failed:', err);
    res.status(500).json({ error: 'Failed to add contact' });
  });
});

// Get emergency contacts
app.get('/api/emergency-contacts', authenticateToken, (req, res) => {
  db.query('SELECT * FROM emergency_contacts WHERE user_id = ? ORDER BY is_primary DESC, name', 
    [req.user.id], (err, results) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      
      res.json({ contacts: results });
    });
});

// ==================== NEWS AND RESOURCES ROUTES ====================

// Get news articles (admin only can add)
app.get('/api/news', (req, res) => {
  db.query(`
    SELECT id, title, summary, url, image_url, published_at, category
    FROM news_articles 
    WHERE is_active = 1 
    ORDER BY published_at DESC 
    LIMIT 10
  `, (err, results) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    
    res.json({ articles: results });
  });
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    timestamp: new Date(),
    uptime: process.uptime()
  });
});

// Error handling
app.use(handleError);

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({ error: 'Endpoint not found' });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  logger.info(`GENSAFE Backend server running on port ${PORT}`);
});
