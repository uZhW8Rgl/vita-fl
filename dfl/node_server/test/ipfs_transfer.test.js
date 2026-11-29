import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import test from 'node:test';

import { fetchIPFSBytes, pinFile } from '../dist/ipfs.js';

const cid = 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku';
const packageBytes = Buffer.from([0, 255, 254, 1, 128, 32, 3, 250]);

async function startKuboStub(t, handler) {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const endpoint = 'http://127.0.0.1:' + server.address().port;
    const environment = {
        IPFS_PROVIDER: 'kubo',
        KUBO_API: endpoint,
        KUBO_GATEWAY: endpoint,
    };
    for (const [key, value] of Object.entries(environment)) {
        const previous = process.env[key];
        process.env[key] = value;
        t.after(() => {
            if (previous === undefined) delete process.env[key];
            else process.env[key] = previous;
        });
    }
    t.after(() => {
        server.closeAllConnections();
        return new Promise(resolve => server.close(resolve));
    });
}

test('pinFile uploads the supplied package snapshot as a named file', { timeout: 4000 }, async t => {
    let upload;
    await startKuboStub(t, (request, response) => {
        const chunks = [];
        request.on('data', chunk => chunks.push(chunk));
        request.on('end', () => {
            upload = { url: request.url, body: Buffer.concat(chunks) };
            response.writeHead(200, { 'Content-Type': 'application/json' });
            response.end(JSON.stringify({ Hash: cid }));
        });
    });

    assert.equal(await pinFile('./absent/lm.bin.enc', packageBytes, 2000), cid);
    assert.equal(upload.url, '/api/v0/add?pin=true&cid-version=1&wrap-with-directory=false');
    assert.ok(upload.body.includes(Buffer.from('filename="lm.bin.enc"')));
    assert.ok(upload.body.includes(packageBytes));
});

test('fetchIPFSBytes limits package bytes on both Kubo API and gateway routes', { timeout: 4000 }, async t => {
    const urls = [];
    await startKuboStub(t, (request, response) => {
        urls.push(request.url);
        response.end(packageBytes);
    });

    assert.deepEqual(await fetchIPFSBytes(cid, { maxBytes: packageBytes.length, timeoutMs: 2000 }), packageBytes);
    await assert.rejects(
        fetchIPFSBytes(cid, { maxBytes: packageBytes.length - 1, timeoutMs: 2000 }),
        /maxContentLength/,
    );
    assert.deepEqual(urls, ['/api/v0/cat?arg=' + cid, '/api/v0/cat?arg=' + cid, '/ipfs/' + cid]);
});
