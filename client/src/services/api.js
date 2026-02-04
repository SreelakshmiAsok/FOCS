import axios from 'axios';

const api = axios.create({
    baseURL: '/api'
});

api.interceptors.request.use((config) => {
    const token = localStorage.getItem('token');
    if (token) {
        config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
});

export const auth = {
    register: (data) => api.post('/auth/register', data),
    login: (data) => api.post('/auth/login', data),
    verifyMFA: (data) => api.post('/auth/verify-mfa', data),
};

export const emails = {
    ingest: (data) => api.post('/emails/ingest', data),
    sync: () => api.post('/emails/sync'),
    getAll: () => api.get('/emails'),
    quarantine: (id) => api.post('/emails/quarantine', { id }),
    release: (id) => api.post('/emails/release', { id }),
    delete: (id) => api.post('/emails/delete', { id }),
};

export const detection = {
    scan: (emailId) => api.post('/detection/scan', { emailId }),
    getReports: () => api.get('/reports'),
};

export const system = {
    getLogs: () => api.get('/logs'),
    getPublicKey: () => api.get('/system/key'),
    rotateKeys: () => api.post('/system/rotate'),
};

export default api;
