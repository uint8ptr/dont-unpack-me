#include <windows.h>
#include <stdint.h>
#define f func

uint8_t *flag_e;
uint32_t *key;

uint8_t **func;
void **dll;

void LoadDll() {
    *dll = LoadLibraryA("findme.dll");
}

void LoadFunctionPtr(const uint8_t *key) {
    // Encrypted string for "GetHandlerProperty2"
    // uint64_t ss[] = {0x939b919eb78b9ab8, 0x8d9a8f908daf8d9a, 0xffffffffffcd868b};
    // for (uint64_t i = 0; i < 3; i++) ss[i] ^= 0xffffffffffffffff;
    uint8_t s[20] = "\x9f\x48\x67\xb4\x62\x81\x64\xb5\x27\x51\x8f\xd1\x66\x23\x6e\xcf\xea\x22\x0f\x00";

    for (size_t i = 0; i < 19; i++) s[i] ^= key[i];
    *func = (uint8_t *) GetProcAddress(*dll, (LPCSTR) s);
}

boolean CheckVersion(DWORD expectedVersion) {
    BYTE versionInfo[1356];

    GetFileVersionInfoA("findme.dll", 0, 1356, (LPVOID) versionInfo);
    return ((VS_FIXEDFILEINFO *) (versionInfo+0x28))->dwProductVersionMS == expectedVersion;
}

// bhackariCTF{7zip_1s_aw3s0m3}
void MakeFlag() {
    flag_e[0] = (*f)[0x15A]; // 4E
    flag_e[1] = (*f)[0x73] ^ (*f)[0x234]; // 36 90 = A6
    flag_e[2] = (*f)[0x191]; // 17
    flag_e[3] = (*f)[0x111] ^ (*f)[0x6B]; // C7 76 = B1
    flag_e[4] = (*f)[0x48]; // 3A
    flag_e[5] = (*f)[0x15] ^ (*f)[0x145]; // DA C1 = 1B
    flag_e[6] = (*f)[0x23] ^ (*f)[0xBF]; // B4 F9 = 4D
    flag_e[7] = (*f)[0x53] ^ (*f)[0x99]; // 26 95 = B3
    flag_e[8] = (*f)[0x60] ^ (*f)[0x189]; // 3B 41 = 7A
    flag_e[9] = (*f)[0x5C] ^ (*f)[0x111]; // D9 C7 = 1E
    flag_e[10] = (*f)[0x177] ^ (*f)[0xAD]; // C0 20 = E0
    flag_e[11] = (*f)[0x18B] ^ (*f)[0x156]; // CB 49 = 82
    flag_e[12] = (*f)[0x226]; // 21
    flag_e[13] = (*f)[0x6B] ^ (*f)[0xE7]; // 76 1C = 6A
    flag_e[14] = (*f)[0x102] ^ (*f)[0x20D]; // 15 47 = 52
    flag_e[15] = (*f)[0x2F]; // 02
    flag_e[16] = (*f)[0x1A1] ^ (*f)[0x9A]; // 38 C2 = FA
    flag_e[17] = (*f)[0x3D] ^ (*f)[0x1BC]; // 33 80 = B3
    flag_e[18] = (*f)[0x7C] ^ (*f)[0x139]; // A7 40 = E7
    flag_e[19] = (*f)[0x1CC] ^ (*f)[0x3E]; // 11 F6 = E7
    flag_e[20] = (*f)[0x1B1]; // DF
    flag_e[21] = (*f)[0xA6] ^ (*f)[0x103]; // 7D A5 = D8
    flag_e[22] = (*f)[0x226]; // 21
    flag_e[23] = (*f)[0x2D]; // E9
    flag_e[24] = (*f)[0x37]; // 12
    flag_e[25] = (*f)[0xDE] ^ (*f)[0x1DF]; // 45 B7 = F2
    flag_e[26] = (*f)[0xAC] ^ (*f)[0x7B]; // 51 85 = D4
    flag_e[27] = (*f)[0x21] ^ (*f)[0xE6]; // 35 BA = 8F
}

void *memset(void *dest, int val, size_t size) {
    uint8_t *ptr = (uint8_t *) dest;

    while (size-- > 0)
        *ptr++ = val;
    
    return dest;
}

void *memcpy(void *dest, const void *src, size_t size) {
    uint8_t *ptr1 = (uint8_t *) dest;
    uint8_t *ptr2 = (uint8_t *) src;

    while (size-- > 0)
        *ptr1++ = *ptr2++;

    return dest;
}

void main() {
    // Get embedded executable address in memory
    DWORD_PTR embeddedPayload = NULL;
    DWORD_PTR sImageBase = GetModuleHandleA(NULL);
    PIMAGE_DOS_HEADER sDosHeader = (PIMAGE_DOS_HEADER) sImageBase;
    PIMAGE_NT_HEADERS64 sNtHeaders = (PIMAGE_NT_HEADERS64) (sImageBase + (sDosHeader->e_lfanew));
    PIMAGE_FILE_HEADER sFileHeader = (PIMAGE_FILE_HEADER) &(sNtHeaders->FileHeader);
    PIMAGE_OPTIONAL_HEADER64 sOptionalHeader = (PIMAGE_OPTIONAL_HEADER64) &(sNtHeaders->OptionalHeader);
    PIMAGE_SECTION_HEADER sSectionTable = (PIMAGE_SECTION_HEADER) ((DWORD_PTR) sOptionalHeader + sFileHeader->SizeOfOptionalHeader);

    for (size_t i = 0; i < sNtHeaders->FileHeader.NumberOfSections; ++i) {
        if (*((DWORD64 *) sSectionTable[i].Name) == 0x782e) // ".x"
            embeddedPayload = sImageBase + sSectionTable[i].VirtualAddress;
    }

    if (embeddedPayload == NULL) return;

    // Get packed executable headers
    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER) embeddedPayload;
    PIMAGE_NT_HEADERS64 pNtHeaders = (PIMAGE_NT_HEADERS64) (embeddedPayload + (pDosHeader->e_lfanew));
    PIMAGE_FILE_HEADER pFileHeader = (PIMAGE_FILE_HEADER) &(pNtHeaders->FileHeader);
    PIMAGE_OPTIONAL_HEADER64 pOptionalHeader = (PIMAGE_OPTIONAL_HEADER64) &(pNtHeaders->OptionalHeader);
    PIMAGE_SECTION_HEADER pSectionTable = (PIMAGE_SECTION_HEADER) ((DWORD_PTR) pOptionalHeader + pFileHeader->SizeOfOptionalHeader);

    // Allocate memory for the unpacked executable
    DWORD_PTR uImageBase = VirtualAlloc(NULL, pOptionalHeader->SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    // Unpack headers
    CopyMemory((LPVOID) uImageBase, (LPVOID) embeddedPayload, pOptionalHeader->SizeOfHeaders);

    // Unpack sections
    for (size_t i = 0; i < pNtHeaders->FileHeader.NumberOfSections; ++i) {
        if (pSectionTable[i].SizeOfRawData > 0) {
            DWORD size = pSectionTable[i].SizeOfRawData;
            DWORD va = pSectionTable[i].VirtualAddress;
            DWORD addr = pSectionTable[i].PointerToRawData;

            CopyMemory((LPVOID) (uImageBase+va), (LPVOID) (embeddedPayload+addr), size);
        }
    }

    // Resolve imports
    IMAGE_DATA_DIRECTORY pImportDirectory = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    PIMAGE_IMPORT_DESCRIPTOR uImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR) (uImageBase + pImportDirectory.VirtualAddress);

    while (uImportDescriptor->Name != NULL) {
		LPCSTR libraryName = (LPCSTR) (uImageBase + uImportDescriptor->Name);
		LPVOID library = LoadLibraryA(libraryName);

        if (library) {
			PIMAGE_THUNK_DATA uImportThunk = NULL;
			uImportThunk = (PIMAGE_THUNK_DATA) (uImageBase + uImportDescriptor->FirstThunk);

			while (uImportThunk->u1.AddressOfData != NULL) {
				if (IMAGE_SNAP_BY_ORDINAL(uImportThunk->u1.Ordinal)) {
					LPCSTR functionOrdinal = (LPCSTR) IMAGE_ORDINAL(uImportThunk->u1.Ordinal);
					uImportThunk->u1.Function = GetProcAddress(library, functionOrdinal);
				} else {
					PIMAGE_IMPORT_BY_NAME functionName = (PIMAGE_IMPORT_BY_NAME) (uImageBase + uImportThunk->u1.AddressOfData);
					DWORD_PTR functionAddress = (DWORD_PTR) GetProcAddress(library, functionName->Name);
					uImportThunk->u1.Function = functionAddress;
				}

				uImportThunk++;
			}
		}

        uImportDescriptor++;
    }

    // Fix .data pointers to unpacked process
    dll = uImageBase + 0x3000;
    func = uImageBase + 0x3008;
    key = uImageBase + 0x3010;
    // flag_d = uImageBase + 0x3020;
    flag_e = uImageBase + 0x3040;

    // Apply call patches
    DWORD_PTR oep = uImageBase + pOptionalHeader->AddressOfEntryPoint;

    *(DWORD64 *) (oep + 0x08) = LoadDll;
    *(DWORD64 *) (oep + 0x1b) = LoadFunctionPtr;
    *(DWORD64 *) (oep + 0x2c) = CheckVersion;
    *(DWORD64 *) (oep + 0x58) = MakeFlag;
    
    // Jump to OEP
    ((void(*)()) oep)();
}