# Secure-Backup-Utility

This project upgrades a vulnerable AES-ECB backup script to a secure AES-GCM backup tool.

## Prerequisites

- **Python** 
- **pip**

## Setup

1. **Clone the repository**

    ```bash
    git clone https://github.com/ITIS-3200-Team-2/Secure-Backup-Utility
    cd Secure-Backup-Utility
    ```

2. **Create a virtual environment (optional but recommended)**
    
    ```bash
    python -m venv .venv     # OR: python3 -m venv .venv
    .venv\Scripts\activate   # OR: source .venv/bin/activate
    ```

3. **Install dependencies**
    
    ```bash
    pip install -r requirements.txt
    ```

4. **Set environment variables**

    This project uses a `.env` to store a hexadecimal encryption key (16, 24, or 32 bytes) for AES-GCM.
    Create a `.env` file in the root directory and add the following:
    
    ```bash
    GCMKEY=<your_secret_key>
    ```

    Replace `<your_secret_key>` with a strong, randomly generated hexadecimal key. One can be generated [here](https://randomkeygen.com/encryption-key).

# Usage

This project includes two programs: `backup.py` and `demo.py`.

**backup.py**

Encrypt or decrypt any file using the vulnerable AES-ECB (`old`) or the fixed AES-GCM version (`new`).

```bash
python backup.py [-h] (--old | --new) (--enc | --dec) input_file [output_file]
```

```bash
# Examples.
python backup.py --new --enc secret.pdf secret.enc
python backup.py --new --dec secret.enc secret_restored.pdf
python backup.py --old --enc secret.pdf secret_ecb.enc
```

**demo.py**

Encrypts an image's raw pixels with both modes, displays the side by side comparison, and saves it to `comparison_result.png`. Used to show pattern leaks.

```bash
python demo.py [-h] [--raw] image_path
```

```bash
# Example.
python demo.py penguin.png
```

> [!NOTE]
> `demo.py` requires image files (no PDFs) and works best on lossless graphics (`.png`/`.bmp`).
