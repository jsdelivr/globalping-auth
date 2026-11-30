import config from 'config';
import process from 'node:process';
import cluster from 'node:cluster';
import { scopedLogger } from './lib/logger.js';
import { createServer } from './lib/server.js';

// Validate the trusted proxy configuration before starting cluster workers.
import './lib/client-ip.js';

const logger = scopedLogger('index');
const port = process.env['PORT'] ?? config.get<number>('server.port');
const workerCount = config.get<number>('server.processes');

const workerFn = async () => {
	const server = await createServer();

	server.listen(port, () => {
		logger.info(`Application started at http://localhost:${port}`);
	});
};

if (cluster.isPrimary) {
	logger.info(`Master ${process.pid} is running with ${workerCount} workers.`);

	for (let i = 0; i < workerCount; i++) {
		cluster.fork();
	}

	cluster.on('exit', (worker, code, signal) => {
		logger.error(`Worker ${worker.process.pid!} died with code ${code} and signal ${signal}.`);

		if (process.env['TEST_DONT_RESTART_WORKERS']) {
			return;
		}

		cluster.fork();
	});
} else {
	logger.info(`Worker ${process.pid} is running`);

	workerFn().catch((error) => {
		logger.error('Failed to start cluster:', error);
		setTimeout(() => process.exit(1), 5000);
	});
}
