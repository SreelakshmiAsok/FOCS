const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET || 'supersecret_security_key';

// Access Control Matrix Mapping
const permissions = {
    User: {
        emails: ['viewOwn', 'scanOwn'],
        reports: ['viewOwn'],
        logs: [],
        system: []
    },
    Analyst: {
        emails: ['viewAll', 'scanAll', 'quarantine'],
        reports: ['viewAll'],
        logs: ['view'],
        system: ['viewIntel']
    },
    Admin: {
        emails: ['viewAll', 'scanAll', 'quarantine'],
        reports: ['viewAll'],
        logs: ['view', 'manage'],
        system: ['manageKeys', 'manageModels', 'viewMatrix']
    }
};

const rbac = (resource, action) => {
    return (req, res, next) => {
        // 1. Authenticate (Check JWT)
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'Unauthorized: Missing token' });
        }

        const token = authHeader.split(' ')[1];
        try {
            const decoded = jwt.verify(token, JWT_SECRET);
            req.user = decoded; // { id, username, role }

            // 2. Authorize (Check Matrix)
            const userRole = req.user.role;
            const userPermissions = permissions[userRole][resource] || [];

            // Check for 'All' action or 'Own' action
            const hasPermission = userPermissions.includes(action) ||
                (action.includes('Own') && userPermissions.includes(action.replace('Own', 'All')));

            if (!hasPermission) {
                return res.status(403).json({ error: `Forbidden: Insufficient permissions for ${resource}:${action}` });
            }

            next();
        } catch (err) {
            return res.status(401).json({ error: 'Unauthorized: Invalid token' });
        }
    };
};

module.exports = rbac;
