
# ============================================================
# SHERU LINK VERIFICATION
# GOD MODE - TERMINAL BANNER
# ============================================================

import os
import sys
import time
import shutil
import platform

# ---------------- COLORS ----------------

G = "\033[38;5;46m"
R = "\033[38;5;196m"
C = "\033[38;5;51m"
W = "\033[97m"
Y = "\033[38;5;226m"
D = "\033[38;5;240m"
B = "\033[1m"
RESET = "\033[0m"

# ---------------- BRANDING ----------------

BANNER = f"""
{G}
 ███████╗██╗  ██╗███████╗██████╗ ██╗   ██╗
 ██╔════╝██║  ██║██╔════╝██╔══██╗██║   ██║
 ███████╗███████║█████╗  ██████╔╝██║   ██║
 ╚════██║██╔══██║██╔══╝  ██╔══██╗██║   ██║
 ███████║██║  ██║███████╗██║  ██║╚██████╔╝
 ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝
{RESET}
{R}    ██╗     ██╗███╗   ██╗██╗  ██╗
       ██║     ██║████╗  ██║██║ ██╔╝
       ██║     ██║██╔██╗ ██║█████╔╝
       ██║     ██║██║╚██╗██║██╔═██╗
       ███████╗██║██║ ╚████║██║  ██╗
       ╚══════╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝{RESET}

{C}          [ LINK VERIFICATION SYSTEM ]{RESET}
{G}          [ AI THREAT INTELLIGENCE ]{RESET}
"""

# ---------------- ANIMATION ----------------

def typewriter(text, delay=0.015):
    for char in text:
        sys.stdout.write(char)
        sys.stdout.flush()
        time.sleep(delay)
    print()


def loading_bar(label, duration=0.5):
    width = 25

    sys.stdout.write(f"{C}[+] {label:<25} {RESET}")
    sys.stdout.flush()

    for i in range(width + 1):
        filled = "█" * i
        empty = "░" * (width - i)

        sys.stdout.write(
            f"\r{C}[+] {label:<25} "
            f"{G}{filled}{D}{empty}{RESET}"
        )
        sys.stdout.flush()
        time.sleep(duration / width)

    print(f" {G}[DONE]{RESET}")


# ---------------- SYSTEM INFORMATION ----------------

def system_info():

    width = shutil.get_terminal_size((80, 24)).columns

    print(f"{D}{'━' * min(width, 60)}{RESET}")

    print(f"{W} SYSTEM       : {G}SHERU LINK VERIFICATION")
    print(f"{W} VERSION      : {G}1.0.0 GOD MODE")
    print(f"{W} PLATFORM     : {G}{platform.system()}")
    print(f"{W} PYTHON       : {G}{platform.python_version()}")
    print(f"{W} ARCHITECTURE : {G}{platform.machine()}")

    print(f"{D}{'━' * min(width, 60)}{RESET}")


# ---------------- MAIN BANNER ----------------

def show_banner():

    os.system("clear" if os.name != "nt" else "cls")

    print(BANNER)

    system_info()

    print()

    loading_bar("INITIALIZING ENGINE")
    loading_bar("LOADING AI MODULE")
    loading_bar("PREPARING ANALYZER")

    print()

    typewriter(
        f"{R}{B}  THE LINK ENDS HERE. TRUST NOTHING. VERIFY EVERYTHING.{RESET}",
        0.01
    )

    print()
    print(f"{G}{B}  SHERU SYSTEM READY.{RESET}")
    print()


# ---------------- STANDALONE TEST ----------------

if __name__ == "__main__":
    show_banner()
  
