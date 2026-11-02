
# SecureWatch
## File Integrity Monitoring and Threat Detection System

SecureWatch is a Python-based cybersecurity application
designed to monitor file integrity, identify suspicious
file activities and generate security alerts.

## Features

- Real-time file monitoring
- SHA-256 file integrity verification
- Trusted baseline management
- File creation, modification and deletion detection
- Centralized security event storage
- Security alert classification
- Live web dashboard
- Administrator authentication
- Role-based access control
- Baseline approval
- Automatic email notifications
- Audit logging
- Login rate limiting
- CSRF protection
- Docker deployment

## Technologies Used

- Python
- Flask
- SQLite
- Watchdog
- SHA-256
- HTML
- CSS
- JavaScript
- Flask-Login
- Flask-WTF
- Flask-Limiter
- Docker

## Project Structure

SecureWatch/
- app.py
- auth.py
- monitor.py
- scanner.py
- integrity.py
- database.py
- notifications.py
- templates/
- static/
- data/
- monitored_files/
- Dockerfile
- docker-compose.yml
- requirements.txt

## Run Locally

1. Install Python and required packages.
2. Configure the .env file.
3. Run the monitoring engine.
4. Run the Flask application.
5. Open http://127.0.0.1:5000

## Run Using Docker

1. Install Docker Desktop.
2. Configure the .env file.
3. Build the Docker images:

   docker compose build

4. Initialize the Docker baseline:

   docker compose run --rm --no-deps --entrypoint python monitor scanner.py --reset

5. Start SecureWatch:

   docker compose up -d

6. Open http://127.0.0.1:5000

## Security

Keep environment credentials private.
Do not commit .env, database files or personal monitored files.

## Future Enhancements

- Multi-device monitoring
- Threat intelligence integration
- Advanced anomaly detection
- Centralized endpoint management
