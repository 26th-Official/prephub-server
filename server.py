from flask import Flask, request, jsonify
import subprocess
import shlex
import os
import sys
import platform
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import logging
from functools import wraps
from flask_cors import CORS



# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
# Enable CORS
CORS(app, resources={r"/*": {"origins": "*"}})


# Thread pool for command execution
executor = ThreadPoolExecutor(max_workers=10)

# Security configuration
ENFORCE_WHITELIST = True
DANGEROUS_COMMANDS = {
    'rm', 'del', 'deltree', 'rd', 'rmdir', 'erase', 'format', 'fdisk', 'mkfs', 'dd',
    'sudo', 'su', 'runas', 'psexec', 'wmic', 'sc', 'net', 'shutdown', 'reboot', 'halt',
    'nmap', 'metasploit', 'sqlmap', 'hydra', 'john', 'hashcat', 'aircrack-ng',
    'passwd', 'chpasswd', 'usermod', 'userdel', 'groupmod',
    'whoami', 'id', 'groups', 'getent', 'finger',
}

ALLOWED_COMMANDS = {
    'ping', 'ping6', 'traceroute', 'tracert', 'tracepath', 'mtr',
    'nslookup', 'dig', 'host', 'resolveip',
    'ip', 'ifconfig', 'ipconfig', 'route', 'netstat', 'ss',
    'nmcli', 'nmtui', 'iwconfig', 'iw', 'wpa_supplicant',
    'arp', 'arping', 'telnet', 'nc', 'nmap', 'curl', 'wget',
    'iwlist', 'wifi', 'airport', 'iperf', 'iperf3', 'speedtest-cli',
    'tcpdump', 'wireshark', 'tshark', 'iptables', 'ufw', 'firewall-cmd', 'pfctl',
    'systemctl', 'service', 'dhclient', 'dhcpcd', 'netsh', 'nbtstat',
    'hostname', 'uname', 'grep', 'awk', 'sed', 'cut', 'sort', 'uniq',
    'cat', 'less', 'more', 'tail', 'head', 'ls', 'dir', 'cd', 'pwd',
    'echo', 'printf'
}

# Rate limiting (simple in-memory store)
request_counts = {}
request_lock = threading.Lock()

def rate_limit(max_requests=10, window=60):
    """Simple rate limiting decorator"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            
            with request_lock:
                if client_ip not in request_counts:
                    request_counts[client_ip] = []
                
                # Remove old requests outside the window
                request_counts[client_ip] = [
                    req_time for req_time in request_counts[client_ip] 
                    if current_time - req_time < window
                ]
                
                # Check rate limit
                if len(request_counts[client_ip]) >= max_requests:
                    return jsonify({
                        'error': 'Rate limit exceeded',
                        'retry_after': window
                    }), 429
                
                # Add current request
                request_counts[client_ip].append(current_time)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def parse_command_pipeline(command):
    """Parse command considering pipes and shell operators."""
    is_windows = platform.system().lower() == 'windows'

    if is_windows:
        commands = []
        current_cmd = ""
        in_quotes = False
        quote_char = None

        i = 0
        while i < len(command):
            char = command[i]
            if not in_quotes and char in ('"', "'"):
                in_quotes = True
                quote_char = char
                current_cmd += char
            elif in_quotes and char == quote_char:
                in_quotes = False
                quote_char = None
                current_cmd += char
            elif not in_quotes and char == '|':
                if current_cmd.strip():
                    commands.append(current_cmd.strip())
                current_cmd = ""
            else:
                current_cmd += char
            i += 1

        if current_cmd.strip():
            commands.append(current_cmd.strip())
        return commands
    else:
        try:
            parts = command.split('|')
            return [part.strip() for part in parts if part.strip()]
        except:
            return [command.strip()]

def validate_command_security(command):
    """Validate command against security rules."""
    try:
        command_parts = parse_command_pipeline(command)

        for cmd_part in command_parts:
            cmd_lower = cmd_part.lower().strip()
            if cmd_lower.startswith('cmd /c '):
                cmd_lower = cmd_lower[7:].strip()

            first_word = cmd_lower.split()[0] if cmd_lower else ""

            if first_word in DANGEROUS_COMMANDS:
                return False, f"Dangerous command detected: {first_word}"

            if ENFORCE_WHITELIST and ALLOWED_COMMANDS and first_word not in ALLOWED_COMMANDS:
                return False, f"Command not in whitelist: {first_word}"

        return True, None

    except Exception as e:
        return False, f"Security validation error: {str(e)}"

def execute_command_async(command):
    """Execute command in thread pool"""
    try:
        args = shlex.split(command)
        is_windows = platform.system().lower() == 'windows'

        if is_windows:
            cmd_args = ['cmd', '/c'] + args
        else:
            cmd_args = args

        result = subprocess.run(
            cmd_args,
            capture_output=True,
            text=True,
            timeout=30,
            cwd=os.getcwd()
        )

        return {
            'command': command,
            'return_code': result.returncode,
            'stdout': result.stdout,
            'stderr': result.stderr,
            'success': result.returncode == 0,
            'platform': platform.system(),
            'thread_id': threading.current_thread().ident
        }

    except subprocess.TimeoutExpired:
        raise Exception('Command execution timed out after 30 seconds')
    except FileNotFoundError:
        raise Exception(f'Command not found: {args[0]}')
    except Exception as e:
        raise Exception(f'Execution failed: {str(e)}')

@app.route('/execute', methods=['POST'])
@rate_limit(max_requests=20, window=60)  # 20 requests per minute
def execute_command():
    """Execute a CLI command and return its output"""
    try:
        data = request.get_json()
        if not data or 'command' not in data:
            return jsonify({'error': 'Missing command in request body'}), 400

        command = data['command'].strip()
        if not command:
            return jsonify({'error': 'Empty command provided'}), 400

        # Security validation
        is_valid, error_msg = validate_command_security(command)
        if not is_valid:
            logger.warning(f"Security violation from {request.remote_addr}: {error_msg}")
            return jsonify({
                'error': error_msg,
                'command_parts': parse_command_pipeline(command)
            }), 403

        # Execute command asynchronously
        try:
            future = executor.submit(execute_command_async, command)
            result = future.result(timeout=35)  # Slightly longer than subprocess timeout
            
            logger.info(f"Command executed successfully: {command[:50]}...")
            return jsonify(result)

        except Exception as e:
            logger.error(f"Command execution failed: {str(e)}")
            return jsonify({'error': str(e)}), 500

    except Exception as e:
        logger.error(f"Server error: {str(e)}")
        return jsonify({'error': f'Server error: {str(e)}'}), 500

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': time.time(),
        'python_version': sys.version,
        'working_directory': os.getcwd(),
        'active_threads': threading.active_count(),
        'security': {
            'whitelist_enforced': ENFORCE_WHITELIST,
            'dangerous_commands_count': len(DANGEROUS_COMMANDS),
            'allowed_commands_count': len(ALLOWED_COMMANDS),
            'platform': platform.system()
        }
    })

@app.route('/stats', methods=['GET'])
def get_stats():
    """Get server statistics"""
    with request_lock:
        total_requests = sum(len(reqs) for reqs in request_counts.values())
        active_ips = len(request_counts)
    
    return jsonify({
        'total_recent_requests': total_requests,
        'active_ips': active_ips,
        'active_threads': threading.active_count(),
        'executor_workers': executor._max_workers
    })

@app.route('/security', methods=['GET'])
def security_info():
    """Get security configuration"""
    return jsonify({
        'whitelist_enforced': ENFORCE_WHITELIST,
        'dangerous_commands': sorted(list(DANGEROUS_COMMANDS)),
        'allowed_commands': sorted(list(ALLOWED_COMMANDS)),
        'platform': platform.system()
    })

from waitress import serve

if __name__ == '__main__':
    print("Starting CLI Command Server with Waitress...")
    print(f"Working directory: {os.getcwd()}")
    print("Server will be available at http://localhost:5000")
    print(f"Whitelist enforced: {ENFORCE_WHITELIST}")
    print(f"Dangerous commands blocked: {len(DANGEROUS_COMMANDS)}")
    print(f"Allowed commands: {len(ALLOWED_COMMANDS)}")
    
    # Use Waitress for production
    serve(app, host='0.0.0.0', port=5000, threads=8)
