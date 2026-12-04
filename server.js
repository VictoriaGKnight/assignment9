const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { db, User, Project, Task } = require('./database/setup');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());

// Generate a signed JWT for an authenticated user
function generateToken(user) {
    return jwt.sign({
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role
    }, process.env.JWT_SECRET, {
        expiresIn: process.env.JWT_EXPIRES_IN,
        algorithm: 'HS256'
    });
}

// JWT authentication middleware
function requireAuth(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            error: 'No token provided'
        });
    }

    try {
        const decoded = jwt.verify(
            authHeader.substring(7),
            process.env.JWT_SECRET,
            { algorithms: ['HS256'] }
        );

        if (!decoded.id || !['employee', 'manager', 'admin'].includes(decoded.role)) {
            return res.status(401).json({
                error: 'Invalid token'
            });
        }

        req.user = {
            id: decoded.id,
            name: decoded.name,
            email: decoded.email,
            role: decoded.role
        };

        next();

    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({
                error: 'Token expired'
            });
        }

        return res.status(401).json({
            error: 'Invalid token'
        });
    }
}

// Role-based authorization middleware
function requireManager(req, res, next) {
    if (!req.user) {
        return res.status(401).json({
            error: 'Authentication required'
        });
    }

    if (req.user.role !== 'manager' && req.user.role !== 'admin') {
        return res.status(403).json({
            error: 'Access denied. Manager role required.'
        });
    }

    next();
}

function requireAdmin(req, res, next) {
    if (!req.user) {
        return res.status(401).json({
            error: 'Authentication required'
        });
    }

    if (req.user.role !== 'admin') {
        return res.status(403).json({
            error: 'Access denied. Admin role required.'
        });
    }

    next();
}

// Test database connection
async function testConnection() {
    try {
        await db.authenticate();
        console.log('Connection to database established successfully.');
    } catch (error) {
        console.error('Unable to connect to the database:', error);
    }
}

testConnection();

// AUTHENTICATION ROUTES

// POST /api/register - Register new user
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (![name, email, password].every(value =>
            typeof value === 'string' && value.trim())) {
            return res.status(400).json({
                error: 'Name, email, and password are required'
            });
        }

        // Check if user exists
        const existingUser = await User.findOne({
            where: { email }
        });

        if (existingUser) {
            return res.status(400).json({
                error: 'User with this email already exists'
            });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create user with default employee role
        const newUser = await User.create({
            name,
            email,
            password: hashedPassword,
            role: 'employee'
        });

        res.status(201).json({
            message: 'User registered successfully',
            token: generateToken(newUser),
            user: {
                id: newUser.id,
                name: newUser.name,
                email: newUser.email,
                role: newUser.role
            }
        });

    } catch (error) {
        console.error('Error registering user:', error);

        res.status(500).json({
            error: 'Failed to register user'
        });
    }
});

// POST /api/login - User login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (![email, password].every(value =>
            typeof value === 'string' && value.trim())) {
            return res.status(400).json({
                error: 'Email and password are required'
            });
        }

        const user = await User.findOne({
            where: { email }
        });

        if (!user) {
            return res.status(401).json({
                error: 'Invalid email or password'
            });
        }

        const isValidPassword = await bcrypt.compare(
            password,
            user.password
        );

        if (!isValidPassword) {
            return res.status(401).json({
                error: 'Invalid email or password'
            });
        }

        res.json({
            message: 'Login successful',
            token: generateToken(user),
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {
        console.error('Error logging in user:', error);

        res.status(500).json({
            error: 'Failed to login'
        });
    }
});

// POST /api/logout - User logout
app.post('/api/logout', (req, res) => {
    res.json({
        message: 'Logout successful'
    });
});

// USER ROUTES

// GET /api/users/profile - Get current user profile
app.get('/api/users/profile', requireAuth, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id, {
            attributes: ['id', 'name', 'email', 'role']
        });

        if (!user) {
            return res.status(404).json({
                error: 'User not found'
            });
        }

        res.json(user);

    } catch (error) {
        console.error('Error fetching user profile:', error);

        res.status(500).json({
            error: 'Failed to fetch user profile'
        });
    }
});

// GET /api/users - Get all users (Admin only)
app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
    try {
        const users = await User.findAll({
            attributes: ['id', 'name', 'email', 'role']
        });

        res.json(users);

    } catch (error) {
        console.error('Error fetching users:', error);

        res.status(500).json({
            error: 'Failed to fetch users'
        });
    }
});

// PROJECT ROUTES

// GET /api/projects - Get projects
app.get('/api/projects', requireAuth, async (req, res) => {
    try {
        const where = {};

        // Employees can only view projects they are assigned to
        if (req.user.role === 'employee') {
            const assignedTasks = await Task.findAll({
                where: {
                    assignedUserId: req.user.id
                },
                attributes: ['projectId']
            });

            where.id = assignedTasks.map(task => task.projectId);
        }

        const projects = await Project.findAll({
            where,
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email', 'role']
                }
            ]
        });

        res.json(projects);

    } catch (error) {
        console.error('Error fetching projects:', error);

        res.status(500).json({
            error: 'Failed to fetch projects'
        });
    }
});

// GET /api/projects/:id - Get single project
app.get('/api/projects/:id', requireAuth, async (req, res) => {
    try {
        // Verify employee is assigned to the project
        if (req.user.role === 'employee') {
            const assignedTask = await Task.findOne({
                where: {
                    projectId: req.params.id,
                    assignedUserId: req.user.id
                }
            });

            if (!assignedTask) {
                return res.status(403).json({
                    error: 'Access denied. Project is not assigned to you.'
                });
            }
        }

        const project = await Project.findByPk(req.params.id, {
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email', 'role']
                },
                {
                    model: Task,
                    required: req.user.role === 'employee',
                    ...(req.user.role === 'employee'
                        ? { where: { assignedUserId: req.user.id } }
                        : {}),
                    include: [
                        {
                            model: User,
                            as: 'assignedUser',
                            attributes: ['id', 'name', 'email', 'role']
                        }
                    ]
                }
            ]
        });

        if (!project) {
            return res.status(404).json({
                error: 'Project not found'
            });
        }

        res.json(project);

    } catch (error) {
        console.error('Error fetching project:', error);

        res.status(500).json({
            error: 'Failed to fetch project'
        });
    }
});

// POST /api/projects - Create new project (Manager or Admin)
app.post('/api/projects', requireAuth, requireManager, async (req, res) => {
    try {
        const {
            name,
            description,
            status = 'active'
        } = req.body;

        const newProject = await Project.create({
            name,
            description,
            status,
            managerId: req.user.id
        });

        res.status(201).json(newProject);

    } catch (error) {
        console.error('Error creating project:', error);

        res.status(500).json({
            error: 'Failed to create project'
        });
    }
});

// PUT /api/projects/:id - Update project (Manager or Admin)
app.put('/api/projects/:id', requireAuth, requireManager, async (req, res) => {
    try {
        const { name, description, status } = req.body;

        const [updatedRowsCount] = await Project.update(
            { name, description, status },
            { where: { id: req.params.id } }
        );

        if (updatedRowsCount === 0) {
            return res.status(404).json({
                error: 'Project not found'
            });
        }

        const updatedProject = await Project.findByPk(req.params.id);

        res.json(updatedProject);

    } catch (error) {
        console.error('Error updating project:', error);

        res.status(500).json({
            error: 'Failed to update project'
        });
    }
});

// DELETE /api/projects/:id - Delete project (Admin only)
app.delete('/api/projects/:id', requireAuth, requireAdmin, async (req, res) => {
    try {
        const deletedRowsCount = await Project.destroy({
            where: { id: req.params.id }
        });

        if (deletedRowsCount === 0) {
            return res.status(404).json({
                error: 'Project not found'
            });
        }

        res.json({
            message: 'Project deleted successfully'
        });

    } catch (error) {
        console.error('Error deleting project:', error);

        res.status(500).json({
            error: 'Failed to delete project'
        });
    }
});

// TASK ROUTES

// GET /api/projects/:id/tasks - Get tasks for a project
app.get('/api/projects/:id/tasks', requireAuth, async (req, res) => {
    try {
        const where = {
            projectId: req.params.id
        };

        // Employees can only view their assigned tasks
        if (req.user.role === 'employee') {
            where.assignedUserId = req.user.id;

            const assignedTask = await Task.findOne({
                where
            });

            if (!assignedTask) {
                return res.status(403).json({
                    error: 'Access denied. Project is not assigned to you.'
                });
            }
        }

        const tasks = await Task.findAll({
            where,
            include: [
                {
                    model: User,
                    as: 'assignedUser',
                    attributes: ['id', 'name', 'email', 'role']
                }
            ]
        });

        res.json(tasks);

    } catch (error) {
        console.error('Error fetching tasks:', error);

        res.status(500).json({
            error: 'Failed to fetch tasks'
        });
    }
});

// POST /api/projects/:id/tasks - Create task (Manager or Admin)
app.post('/api/projects/:id/tasks', requireAuth, requireManager, async (req, res) => {
    try {
        const {
            title,
            description,
            assignedUserId,
            priority = 'medium'
        } = req.body;

        // Verify project exists
        const project = await Project.findByPk(req.params.id);

        if (!project) {
            return res.status(404).json({
                error: 'Project not found'
            });
        }

        // Verify task is assigned to an employee
        const assignedUser = await User.findByPk(assignedUserId);

        if (!assignedUser || assignedUser.role !== 'employee') {
            return res.status(400).json({
                error: 'Task must be assigned to an employee'
            });
        }

        const newTask = await Task.create({
            title,
            description,
            projectId: req.params.id,
            assignedUserId,
            priority,
            status: 'pending'
        });

        res.status(201).json(newTask);

    } catch (error) {
        console.error('Error creating task:', error);

        res.status(500).json({
            error: 'Failed to create task'
        });
    }
});

// PUT /api/tasks/:id - Update task
app.put('/api/tasks/:id', requireAuth, async (req, res) => {
    try {
        const {
            title,
            description,
            status,
            priority
        } = req.body;

        const task = await Task.findByPk(req.params.id);

        if (!task) {
            return res.status(404).json({
                error: 'Task not found'
            });
        }

        if (req.user.role === 'employee') {

            // Employees can only update their own tasks
            if (task.assignedUserId !== req.user.id) {
                return res.status(403).json({
                    error: 'You can only update your own tasks'
                });
            }

            // Employees can only change task status
            if (Object.keys(req.body).some(key => key !== 'status')) {
                return res.status(403).json({
                    error: 'Employees can only update task status'
                });
            }

            if (typeof status !== 'string' || !status.trim()) {
                return res.status(400).json({
                    error: 'Status is required'
                });
            }

            await task.update({
                status
            });

        } else {

            // Managers and admins can update task details
            await task.update({
                title,
                description,
                status,
                priority
            });
        }

        res.json(task);

    } catch (error) {
        console.error('Error updating task:', error);

        res.status(500).json({
            error: 'Failed to update task'
        });
    }
});

// DELETE /api/tasks/:id - Delete task (Manager or Admin)
app.delete('/api/tasks/:id', requireAuth, requireManager, async (req, res) => {
    try {
        const deletedRowsCount = await Task.destroy({
            where: { id: req.params.id }
        });

        if (deletedRowsCount === 0) {
            return res.status(404).json({
                error: 'Task not found'
            });
        }

        res.json({
            message: 'Task deleted successfully'
        });

    } catch (error) {
        console.error('Error deleting task:', error);

        res.status(500).json({
            error: 'Failed to delete task'
        });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`Server running on port http://localhost:${PORT}`);
});