import streamlit as st
import hashlib
import re
import binascii

# Set page configuration
st.set_page_config(page_title="Evidence Locker", page_icon="🕵️‍♂️", layout="wide")

st.title("🕵️‍♂️ Forensic File Examiner")
st.markdown("### Digital Evidence Acquisition & Analysis Tool")
st.write("Upload a suspicious file to extract metadata, signatures, and hidden strings without executing it.")

# Sidebar for analyst settings
with st.sidebar:
    st.header("Analyst Controls")
    show_hex = st.checkbox("Show Hex Dump", value=True)
    
    # Slider for string extraction length, too short = garbage data, too long = might miss passwords
    string_len = st.slider("Min String Length", min_value=4, max_value=15, value=6)
    
    st.info("Files are processed in memory and not saved to disk for security.")

# Functions to process the file data

def calculate_hashes(file_bytes):
    """
    Generates MD5, SHA1, and SHA256 hashes for evidence integrity.
    """
    # MD5 is fast but older
    md5 = hashlib.md5(file_bytes).hexdigest()
    sha1 = hashlib.sha1(file_bytes).hexdigest()
    # SHA256 is the standard for proving the file hasn't been tampered with
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    
    return md5, sha1, sha256

def get_magic_type(hex_signature):
    """
    Checks the file header (magic bytes) to find the real file type.
    """
    sig = hex_signature.upper()
    
    # Check against known signatures
    if sig.startswith("25504446"): return "PDF Document"
    if sig.startswith("89504E47"): return "PNG Image"
    if sig.startswith("FFD8FF"):   return "JPEG Image"
    if sig.startswith("504B0304"): return "ZIP / DOCX / XLSX"
    if sig.startswith("4D5A"):     return "Windows Executable (EXE/DLL)"
    if sig.startswith("7F454C46"): return "Linux Executable (ELF)"
    
    return "Unknown Binary Format"

def extract_strings(data, min_length):
    """
    Finds readable text (ASCII) inside binary files like EXEs or images.
    """
    try:
        # Regex to find sequences of printable chars
        regex = b"[ -~]{" + str(min_length).encode() + b",}"
        bytes_list = re.findall(regex, data)
        
        # Decode bytes back to strings so we can read them
        return [b.decode("utf-8", errors="ignore") for b in bytes_list]
    except Exception as e:
        return [f"Error extracting strings: {e}"]

# Main app logic

uploaded_file = st.file_uploader("Drop Evidence File Here", help="Max 200MB")

if uploaded_file is not None:
    # Read file into memory (RAM)
    file_bytes = uploaded_file.getvalue()
    
    # Basic info
    file_name = uploaded_file.name
    file_size = len(file_bytes)
    
    # Calculate integrity hashes
    md5, sha1, sha256 = calculate_hashes(file_bytes)
    
    # Get magic bytes (first 8 bytes are usually enough)
    magic_bytes = binascii.hexlify(file_bytes[:8]).decode()
    detected_type = get_magic_type(magic_bytes)

    # Display results
    col1, col2 = st.columns(2)
    
    # Column 1: Technical Details
    with col1:
        st.subheader("📁 File Integrity")
        st.text_input("Filename", file_name, disabled=True)
        st.text_input("Size (Bytes)", file_size, disabled=True)
        st.text_input("MD5 Hash", md5, disabled=True)
        st.text_input("SHA256 Hash", sha256, disabled=True)
        
    # Column 2: File Type Analysis
    with col2:
        st.subheader("🔍 True File Type Analysis")
        
        extension = file_name.split(".")[-1] if "." in file_name else "None"
        st.metric("Extension Says", extension)
        
        # Check if extension matches content, hackers often rename exe to pdf
        is_suspicious = False
        
        if "Unknown" not in detected_type:
            # If it looks like an EXE but says it's a PDF, flag it
            if "Executable" in detected_type and not file_name.lower().endswith(".exe"):
                is_suspicious = True
        
        if is_suspicious:
            st.error(f"⚠️ MISMATCH DETECTED! \nReal Signature: {detected_type}")
        else:
            st.success(f"✅ Verified Signature: {detected_type}")
            
        st.code(f"Magic Bytes Found: {magic_bytes.upper()}", language="text")

    st.divider()

    # Tabs for deeper analysis
    tab1, tab2 = st.tabs(["📝 Extracted Strings", "🔢 Hex Dump"])

    # Tab for finding hidden text
    with tab1:
        st.write(f"Extracting readable text (Min Length: {string_len})...")
        
        strings_found = extract_strings(file_bytes, string_len)
        
        if strings_found:
            # Only show the first 1000 so the browser doesn't crash
            preview_count = 1000
            st.caption(f"Showing first {preview_count} strings found (Total: {len(strings_found)})")
            
            st.text_area("Strings Output", "\n".join(strings_found[:preview_count]), height=400)
            
            # Let user download the full list
            st.download_button(
                label="Download All Strings", 
                data="\n".join(strings_found), 
                file_name="strings_dump.txt"
            )
        else:
            st.warning("No readable strings found. The file might be encrypted.")

    # Tab for raw hex view
    with tab2:
        if show_hex:
            st.write("First 512 Bytes Hex View:")
            
            # Create a hexdump of the start of the file
            hex_view = binascii.hexlify(file_bytes[:512]).decode()
            formatted_hex = " ".join([hex_view[i:i+2] for i in range(0, len(hex_view), 2)])
            
            st.code(formatted_hex, language="text")
        else:
            st.info("Hex dump hidden (Enable in sidebar)")