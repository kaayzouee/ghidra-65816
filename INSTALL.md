# Install ghidra-65816

Download the extension ZIP matching your exact Ghidra version. Move any manually installed
65816 processor module outside the Ghidra installation to avoid duplicate languages.
In the project window, open **File → Install Extensions**, click **+**, select the ZIP,
enable the extension and restart Ghidra.

Import an supported LoROM or HiROM cartridge using **SNES ROM** and start at **RESET**.
For other W65C816S binaries, choose **Raw Binary**, select the **65816** language,
and configure the memory map and initial CPU state. The optional analysis and repair
scripts are available in **Window → Script Manager**.

See the [project repository](https://github.com/kaayzouee/ghidra-65816) for supported
cartridge sizes, processor limitations, script usage and development instructions.
