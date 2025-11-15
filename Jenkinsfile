pipeline {
    agent any

    environment {
        PYTHON_VERSION = '3.11'
    }

    stages {
        stage('Setup') {
            steps {
                sh '''
                    python${PYTHON_VERSION} -m venv venv
                    . venv/bin/activate
                    pip install --upgrade pip
                    pip install -e .
                '''
            }
        }

        stage('Security Scan') {
            steps {
                sh '''
                    . venv/bin/activate
                    secure-review analyze . \
                        --format json \
                        --output security-results.json \
                        --fail-on high
                '''
            }
        }

        stage('Generate Reports') {
            steps {
                sh '''
                    . venv/bin/activate
                    secure-review analyze . --format html --output security-report.html
                    secure-review analyze . --format sarif --output security.sarif
                '''
            }
        }

        stage('Dependency Check') {
            steps {
                sh '''
                    . venv/bin/activate
                    secure-review analyze . --use-safety --format json --output deps.json
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: '*.json,*.html,*.sarif', allowEmptyArchive: true
            publishHTML([
                allowMissing: false,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: '.',
                reportFiles: 'security-report.html',
                reportName: 'Security Scan Report'
            ])
        }
        failure {
            echo 'Security vulnerabilities found! Please review the report.'
        }
        success {
            echo 'Security scan completed successfully!'
        }
    }
}
