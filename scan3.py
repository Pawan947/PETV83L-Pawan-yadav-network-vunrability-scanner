import os
import subprocess
import sys
from typing import Optional
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.messages import SystemMessage
from langchain.chains import LLMChain
from langchain.memory import ConversationBufferMemory
from langchain.chains import ConversationChain
from dotenv import load_dotenv
import scanner_module

from google.generativeai.types import FunctionDeclaration
import google.generativeai as genai







load_dotenv()  # Load environment variables from .env file
# Import MemvidChat if available
try:
    from memvid import MemvidChat
    MEMVID_AVAILABLE = True
except ImportError:
    print("⚠️ MemvidChat not available. Video context features will be disabled.")
    MEMVID_AVAILABLE = False


# network device scan ip

import socket
from scapy.all import ARP, Ether, srp, conf, IP, ICMP, sr1

def get_network_info():
    try:
        # Local IP via dummy socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        # Default gateway via scapy
        route = conf.route.route("0.0.0.0")
        gateway_ip = route[2]
        iface = route[0]

        # Assume /24 CIDR
        ip_range = local_ip.rsplit('.', 1)[0] + ".0/24"
        return local_ip, gateway_ip, ip_range, iface
    except Exception as e:
        print(f"❌ Error getting network info: {e}")
        return None, None, None, None

def arp_scan(ip_range):
    print(f"[*] ARP scanning {ip_range}...")
    devices = []
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_range)
    result = srp(pkt, timeout=2, verbose=0)[0]
    for sent, recv in result:
        devices.append({"ip": recv.psrc, "mac": recv.hwsrc})
    return devices

def guess_os(ip):
    try:
        pkt = IP(dst=ip)/ICMP()
        reply = sr1(pkt, timeout=1, verbose=0)
        if reply and reply.haslayer(IP):
            ttl = reply.ttl
            if ttl >= 128:
                return f"Windows (TTL={ttl})"
            elif ttl >= 64:
                return f"Linux/macOS (TTL={ttl})"
            elif ttl >= 255:
                return f"Network Device (TTL={ttl})"
            else:
                return f"Unknown (TTL={ttl})"
        else:
            return "No ICMP reply"
    except:
        return "Ping error"

def print_map(devices, gateway_ip):
    print(f"\n🗺️  Network Map")
    print(f"📡 Default Gateway IP: {gateway_ip}")

    gateway_mac = next((d['mac'] for d in devices if d['ip'] == gateway_ip), None)
    if gateway_mac:
        print(f"🛡️  Gateway MAC: {gateway_mac}")
    else:
        print("⚠️  Gateway MAC not found.")

    print("\n💻 Connected Devices:\n")
    for d in devices:
        ip = d['ip']
        mac = d['mac']
        if ip == gateway_ip:
            continue
        os_guess = guess_os(ip)
        print(f"IP: {ip:<15} MAC: {mac}   🧠 OS Guess: {os_guess}")
        if gateway_mac and mac[:8] == gateway_mac[:8]:
            print("   ↳ Likely directly connected to gateway\n")
        else:
            print("   ↳ Possibly via switch or extender\n")


def net_status():
    local_ip, gateway_ip, ip_range, iface = get_network_info()
    if not all([local_ip, gateway_ip, ip_range]):
        print("❌ Auto-detection failed.")
        return

    print(f"🔎 Interface: {iface}")
    print(f"📶 Local IP:  {local_ip}")
    print(f"🌐 Gateway:   {gateway_ip}")
    print(f"📡 Subnet:    {ip_range}")

    devices = arp_scan(ip_range)
    print_map(devices, gateway_ip)





GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
genai.configure(api_key=GOOGLE_API_KEY)

# === MEMORY & LLM SETUP ===
llm = ChatGoogleGenerativeAI(model="gemini-2.0-flash", google_api_key=GOOGLE_API_KEY)
memory = ConversationBufferMemory(return_messages=True)
conversation = ConversationChain(memory=memory, llm=llm)

# === GEMINI FUNCTION CALLING SETUP ===
model = genai.GenerativeModel(
    model_name="gemini-2.0-flash",
    tools=[
        FunctionDeclaration(
            name="run_command",
            description="Run a Windows CMD command based on purpose.",
            parameters={
                "type": "object",
                "properties": {
                    "purpose": {"type": "string"},
                    "command": {"type": "string"},
                },
                "required": ["purpose", "command"],
            },
        )
    ],
    system_instruction=(
        "You are a text-based red team assistant. The user will give you network recon or command-line tasks. "
        "Always respond with structured Windows CMD commands using function calling, especially for tools like Nmap. "
        "Avoid general conversations or explanations."
    )
)

# === RUN CMD WITHOUT TIMEOUT ===
def run_command(cmd: str):
    try:
        # No timeout applied here
        process = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return process.stdout.strip()
    except Exception as e:
        return f"❌ Error running command: {str(e)}"

# === RUN CMD WITH CORRECTION SUPPORT ===
def run_command_with_correction(purpose: str, raw_cmd: str):
    print(f"\n⚙️ Running: {raw_cmd}")
    output = run_command(raw_cmd)

    if "not recognized" in output.lower() or "error" in output.lower() or "Invalid" in output:
        print("🔁 Command failed. Asking Gemini to fix it...")
        correction = model.generate_content(
            f"The following CMD command failed:\n'{raw_cmd}'\nPurpose: {purpose}\nReturn a corrected CMD command only."
        )
        fixed_cmd = correction.text.strip()
        print("🛠️ Suggested fix:", fixed_cmd)
        return run_command(fixed_cmd)

    return output







class NmapRedTeamAssistant:
    def __init__(self, video_path: str = "knowledge_base.mp4", index_path: str = "knowledge_index.json"):
        self.video_path = video_path
        self.index_path = index_path
        self.chat = None
        self.llm = None
        self.chain = None
        self.memory = None
        self.conversation = None
        
        # Initialize components
        self._initialize_video_chat()
        self._initialize_llm()
        self._setup_memory_and_chain()
    
    def _initialize_video_chat(self):
        """Initialize MemvidChat if available and files exist"""
        if not MEMVID_AVAILABLE:
            return
            
        if os.path.exists(self.video_path) and os.path.exists(self.index_path):
            try:
                self.chat = MemvidChat(self.video_path, self.index_path)
                self.chat.start_session()
                print("✅ Video chat initialized successfully")
            except Exception as e:
                print(f"⚠️ Failed to initialize video chat: {e}")
                self.chat = None
        else:
            print(f"⚠️ Video files not found: {self.video_path}, {self.index_path}")
    
    def _initialize_llm(self):
        """Initialize the LLM with API key from environment variable"""
        api_key = os.getenv('GOOGLE_API_KEY')
        if not api_key:
            print("❌ Error: Please set GOOGLE_API_KEY environment variable")
            print("   Example: export GOOGLE_API_KEY='your-api-key-here'")
            sys.exit(1)
        
        try:
            self.llm = ChatGoogleGenerativeAI(
                model="gemini-2.0-flash",
                google_api_key=api_key
            )
            print("✅ LLM initialized successfully")
        except Exception as e:
            print(f"❌ Failed to initialize LLM: {e}")
            sys.exit(1)
    
    def _setup_memory_and_chain(self):
        """Setup memory and conversation chain"""
        try:
            self.memory = ConversationBufferMemory(return_messages=True)
            self.conversation = ConversationChain(memory=self.memory, llm=self.llm)
            
            # System message to guide AI behavior
            system_message = SystemMessage(
                content="""You are a red team cybersecurity Nmap expert assistant. 
                Use provided context to answer clearly, with examples and next actions if possible. 
                Respond strictly to what is asked with no extra information. 
                Operate strictly in red team role, no blue team or defensive actions. 
                Use only Nmap and your knowledge - no other tools or commands. 
                Provide CVE information based on OS and version when relevant.
                Always prioritize ethical hacking and authorized penetration testing only."""
            )
            
            # Prompt template for LangChain
            prompt = ChatPromptTemplate.from_messages([
                system_message,
                ("human", "{question}")
            ])
            
            # Combine LLM with prompt
            self.chain = LLMChain(llm=self.llm, prompt=prompt)
            print("✅ Memory and chain initialized successfully")
            
        except Exception as e:
            print(f"❌ Failed to setup memory and chain: {e}")
            sys.exit(1)
    
    def get_vulnerable_devices(self):
        """Get information about vulnerable devices from video context"""
        if not self.chat:
            print("⚠️ Video chat not available. Cannot retrieve vulnerable devices info.")
            return
        
        try:
            result = self.chat.chat("how many vulnerable devices are there in this network return their ip and mac address only with os")
            print(f"\n🧠 Total Vulnerable Devices:\n{result}\n")
        except Exception as e:
            print(f"❌ Error getting vulnerable devices: {e}")
    
    def run_nmap_command(self, command: str) -> Optional[str]:
        """Execute Nmap command with security checks"""
        # Basic security check - only allow nmap commands
        if not command.strip().startswith('nmap'):
            print("❌ Only nmap commands are allowed for security reasons")
            return None
        
        try:
            print(f"🔍 Executing Nmap command: {command}")
            
            # Use shell=False for better security
            cmd_parts = command.split()
            process = subprocess.Popen(
                cmd_parts, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE
            )
            
            stdout, stderr = process.communicate()
            
            if stderr and stderr.strip():
                print(f"❌ Nmap Error: {stderr.decode() if isinstance(stderr, bytes) else stderr}")
                return None
            
            return stdout.decode() if isinstance(stdout, bytes) else stdout
            
        except FileNotFoundError:
            print("❌ Nmap not found. Please install nmap first.")
            return None
        except Exception as e:
            print(f"⚠️ Exception during Nmap execution: {e}")
            return None
    
    def get_ai_response(self, question: str, context: str = "") -> str:
        """Get AI response with optional context"""
        try:
            if context:
                full_question = f"Context: {context}\n\nQuestion: {question}"
            else:
                full_question = question
            
            response = self.chain.run(question=full_question)
            return response
        except Exception as e:
            print(f"❌ Error getting AI response: {e}")
            return "Sorry, I couldn't process your request."
    
    def handle_ai_mode(self, user_input: str):
        """Handle AI mode queries with video context"""
        if not self.chat:
            print("⚠️ Video chat not available. Using AI without video context.")
            response = self.get_ai_response(user_input)
            print(f"\n🧠 Answer:\n{response}\n")
            return
        
        try:
            # Get context from video
            context = self.chat.chat(user_input)
            full_question = f"scan databse Context : {context}\n\nGive command for what I asked, strictly return command only for: {user_input}"
            
           
            response = self.get_ai_response("strictly return only relevent specific info for question use context. "+full_question)
            print(f"\n🧠 Answer:\n{response}\n")
            
            # Add to memory
            self.memory.chat_memory.add_user_message(user_input)
            self.memory.chat_memory.add_ai_message(response)
            
        except Exception as e:
            print(f"❌ Error in AI mode: {e}")
    
    def analyze_nmap_output(self, nmap_cmd: str, nmap_output: str):
        """Analyze Nmap output with AI"""
        try:
            followup_question = (
                "Analyze full scan result, find any kind of vulnerability, "
                "especially zero-day or misconfigurations. "
                "Suggest priority-level and next exploit commands in a quick, formatted response.\n"
                "strictly return only relevent specific info dont return any extra info\n or warning.\n"
                f"Scan Output:\n{nmap_output}"
            )
            
            context = ""
            if self.chat:
                context = self.chat.chat(followup_question)
              
            
            response = self.get_ai_response(followup_question, context)
            print(f"\n🧠 Analysis:\n{response}\n")
            
            # Add to memory
            self.memory.chat_memory.add_user_message(nmap_cmd)
            self.memory.chat_memory.add_ai_message(f"Nmap result: {nmap_output}\nAnalysis: {response}")
            
        except Exception as e:
            print(f"❌ Error analyzing Nmap output: {e}")
    
    def run_interactive_session(self):
        """Run the main interactive session"""
        print("=" * 60)
        print("🔴 NMAP RED TEAM ASSISTANT")
        print("=" * 60)
        print("⚠️  WARNING: This tool is for authorized penetration testing only!")
        print("⚠️  Ensure you have proper authorization before scanning any network.")
        print("=" * 60)
        
        # Get vulnerable devices info if available
        self.get_vulnerable_devices()
        
        print("\n👋 Welcome to the Nmap Red Team Assistant!")
        print("Commands:")
        print("  • Type 'exit' to quit")
        print("  • Type 'help' for help")
        print("  • Start with '.' for AI mode (e.g., '.scan for web servers')")
        print("  • Enter nmap commands directly (e.g., 'nmap -sV target')")
        print("=" * 60)
        
        while True:
            try:
                user_input = input("\n🔍 Enter command: ").strip()
                
                if user_input.lower() == 'exit':
                    print("👋 Exiting session. Stay ethical!")
                    break
                
                if user_input.lower() == 'help':
                    print("\n📖 Help:")
                    print("  • AI Mode: Start with '.' (e.g., '.scan for vulnerabilities')")
                    print("  • Direct Nmap: Enter nmap commands (e.g., 'nmap -sV 192.168.1.1')")
                    print("  • 'exit' to quit")
                    continue
                
                if not user_input:
                    continue
                
                if user_input.startswith('.'):
                    # AI mode
                    self.handle_ai_mode(user_input[1:])
                elif user_input.startswith('stat'):
                    net_status()
                elif user_input.startswith('vuln'):
                    scanner_module.run_scan(input("enter adrr scan : "), build_video=True)


                elif user_input.startswith('mode2'):
                  
                     try:
                            command_text = input("📝 Enter scan purpose or CMD command: ").strip()

                            if not command_text:
                                continue
                            if command_text.lower() in ("exit", "quit"):
                                print("👋 Exiting.")
                                break

                            memory.chat_memory.add_user_message(command_text)
                            response = model.generate_content(command_text)

                            if not response.candidates or not response.candidates[0].content.parts:
                                print("⚠️ Gemini gave no valid response.")
                                continue

                            part = response.candidates[0].content.parts[0]

                            # 🔧 If function_call response
                            if hasattr(part, "function_call") and part.function_call:
                                func_call = part.function_call
                                args = func_call.args or {}
                                purpose = args.get("purpose", "")
                                cmd = args.get("command", "")

                                if cmd:

                                    output = run_command_with_correction(purpose, cmd)
                                   
                                    print("\n📤 Output:\n", output)
                                else:
                                    print("⚠️ Gemini did not return a valid command.")

                            # ✏️ If plain text instead of function_call
                            elif hasattr(part, "text") and part.text:
                                reply = part.text.strip()
                               
                                print("🤖 Gemini:", reply)

                            else:
                                print("⚠️ No valid Gemini response.")

                     except Exception as e:
                                    print("❌ Error:", str(e))










                else:
                    # Direct nmap command
                    nmap_output = self.run_nmap_command(user_input)
                    if nmap_output:
                        print("\n" + "=" * 50)
                        print(f"Nmap Output:\n{nmap_output}")
                        print("=" * 50)
                        
                        # Analyze output with AI
                        self.analyze_nmap_output(user_input, nmap_output)
                    else:
                        print("⚠️ No valid Nmap output to analyze.")
                        
            except KeyboardInterrupt:
                print("\n👋 Session interrupted. Exiting...")
                break
            except Exception as e:
                print(f"❌ Unexpected error: {e}")
                print("Continuing session...")

def main():
    """Main function"""
    try:
        assistant = NmapRedTeamAssistant()
        assistant.run_interactive_session()
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()