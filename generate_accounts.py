"""Run the interactive mobile guest generator."""
import os
os.environ.setdefault('PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION', 'python')
if __name__ == '__main__':
    from google_dns import install as _install_google_dns
    _install_google_dns()
from oppy_guest import generate_accounts_interactive
if __name__ == '__main__':
    made = generate_accounts_interactive()
    print(f'\n  Created {len(made)} account(s). Squads ready in Squad Manager.', flush=True)
