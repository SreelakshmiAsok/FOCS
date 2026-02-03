const net = require('net');
const server = net.createServer();

server.once('error', (err) => {
    if (err.code === 'EADDRINUSE') {
        console.log('PORT 5000 IS BUSY');
    } else {
        console.log('Error:', err.message);
    }
    process.exit(1);
});

server.listen(5000, () => {
    console.log('PORT 5000 IS FREE');
    server.close();
    process.exit(0);
});
