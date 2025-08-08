import express from 'express';
import bcrypt from 'bcryptjs';
import dotenv from 'dotenv';
import jwt from 'jsonwebtoken';

dotenv.config();

const app = express();
app.use(express.json());

let users = [];

// Authorization middleware
function auth(req, res, next) {
    const token = req.header('x-auth-token');
    if (!token) return res.status(401).json({ message: 'No token, authorization denied' });

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded.id;
        next();
    } catch (err) {
        res.status(400).json({ message: 'Token is not valid' });
    }
}

// Register endpoint
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;
        
        // Validate input
        if (!username || !email || !password) {
            return res.status(400).json({ message: 'Please provide all fields' });
        }

        // Check if user exists
        const userExists = users.find(u => u.email === email);
        if (userExists) return res.status(400).json({ message: 'User already exists' });

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // Create user
        const newUser = {
            id: Date.now().toString(),
            username,
            email,
            password: hashedPassword,
            profile: {}
        };
        
        users.push(newUser);
        
        // Create token
        if (!process.env.JWT_SECRET) {
            throw new Error('JWT_SECRET not configured');
        }
        
        const token = jwt.sign({ id: newUser.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
        res.status(201).json({ token });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Login endpoint
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        // Validate input
        if (!email || !password) {
            return res.status(400).json({ message: 'Please provide email and password' });
        }

        // Check if user exists
        const user = users.find(u => u.email === email);
        if (!user) return res.status(400).json({ message: 'Invalid credentials' });

        // Check password
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ message: 'Invalid credentials' });

        // Create token
        const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
        res.json({ token });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Update profile
app.put('/api/profile', auth, (req, res) => {
    console.log(req.body);
    try {
        const { bio, age, location } = req.body;
        const user = users.find(u => u.id === req.user);  
        
        if (!user) return res.status(404).json({ message: 'User not found!' });
        
        user.profile = { bio, age, location };
        res.status(200).json(user.profile);
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get profile
app.get('/api/profile', auth, (req, res) => {
    try {
        const user = users.find(u => u.id === req.user);
        if (!user) return res.status(404).json({ message: 'User not found!' });
        
        res.json({ 
            username: user.username, 
            email: user.email, 
            profile: user.profile 
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Server error' });
    }
});

app.get('/api/users', (req, res)=>{
    res.json({users});
})

app.listen(5000, () => {
    console.log('Server running on port 5000');
});