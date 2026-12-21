    # Save the host's flags and nonvolatile registers on S1.
    pushfd
    push ebx
    push ebp
    push esi
    push edi

    # Five pushes moved the cdecl arguments by 20 bytes.
    mov eax, [esp + 24]
    mov edx, [esp + 28]
    mov [eax + 36], esp
    mov [eax + 40], edx
    lea edx, [2f]
    mov [eax + 44], edx

    # Restore guest CF, PF, AF, ZF, SF and OF.
    pushfd
    pop ecx
    and ecx, 0xfffff72a
    mov edx, [eax + 32]
    and edx, 0x8d5
    or ecx, edx
    push ecx
    popfd
    mov ecx, [eax + 4]
    mov edx, [eax + 8]
    mov ebx, [eax + 12]
    mov ebp, [eax + 20]
    mov esi, [eax + 24]
    mov edi, [eax + 28]
    mov esp, [eax + 16]
    jmp dword ptr [eax + 40]

    # The cache exit saved guest EAX and put the frame pointer in EAX.
2:
    mov [eax + 4], ecx
    mov [eax + 8], edx
    mov [eax + 12], ebx
    mov [eax + 16], esp
    mov [eax + 20], ebp
    mov [eax + 24], esi
    mov [eax + 28], edi
    mov esp, [eax + 36]
    pushfd
    pop dword ptr [eax + 32]
    pop edi
    pop esi
    pop ebp
    pop ebx
    popfd
    ret
