import os
import sys
import subprocess
import webbrowser
import time

def check_and_install_dependencies():
    """Tizim uchun zarur bo'lgan qo'shimcha kutubxonalarni tekshiradi va o'rnatadi."""
    required = ["fastapi", "uvicorn", "python-multipart"]
    missing = []
    
    for lib in required:
        try:
            # Tekshirish
            __import__(lib.replace("-", "_"))
        except ImportError:
            missing.append(lib)
            
    if missing:
        print(f"[INFO] Quyidagi kutubxonalar yetishmayapti: {missing}")
        print("[INFO] Avtomatik o'rnatish boshlanmoqda...")
        
        # Virtual muhit (env) ichida pip ni chaqirish
        python_exe = sys.executable
        try:
            subprocess.check_call([python_exe, "-m", "pip", "install", *missing])
            print("[OK] Barcha kutubxonalar muvaffaqiyatli o'rnatildi!")
        except Exception as e:
            print(f"[XATO] Kutubxonalarni o'rnatishda xatolik: {e}")
            print("[TAVSIYA] Terminalda qo'lda ishga tushiring: pip install fastapi uvicorn python-multipart")
            sys.exit(1)

if __name__ == "__main__":
    print("=" * 60)
    print("      BIOMETRIK ERI TIZIMI v3.0 — WEB TERMINAL LAUNCHER")
    print("=" * 60)
    
    # 1. Kutubxonalarni tekshirish
    check_and_install_dependencies()
    
    # 2. Brauzerni ochish (FastAPI server yuklanishidan oldin ozgina kechikish bilan)
    url = "http://localhost:8000"
    print(f"[INFO] Veb brauzer ochilmoqda: {url}")
    
    # Server start bo'lguncha 1.5 soniya kutib keyin brauzerni ochishga so'rov yuborish
    def open_browser():
        time.sleep(1.5)
        webbrowser.open(url)
        
    import threading
    threading.Thread(target=open_browser, daemon=True).start()
    
    # 3. Uvicorn FastAPI serverni ishga tushirish
    print("[INFO] FastAPI server ishga tushmoqda...")
    try:
        import uvicorn
        uvicorn.run("web_server:app", host="127.0.0.1", port=8000, reload=True)
    except KeyboardInterrupt:
        print("\n[INFO] Server to'xtatildi. Rahmat!")
    except Exception as e:
        print(f"\n[XATO] Server ishga tushmadi: {e}")
