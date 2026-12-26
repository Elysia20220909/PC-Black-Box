using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace DestinyBlackBox;

/// <summary>
/// Replaces the default DACL on this process object and its threads so a later same-user OpenProcess
/// or OpenThread request cannot read its memory, write to it, start a thread inside it, hijack a thread
/// context or queue an APC, or duplicate its file handles. The bytes of an untrusted download live in
/// this address space while it is being parsed. Handles obtained before this DACL is applied cannot be
/// revoked; kernel and administrator access also remain out of scope.
/// </summary>
internal static class ProcessObjectLockdown
{
    private const uint ProcessTerminate = 0x0001;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint ThreadQueryLimitedInformation = 0x0800;
    private const uint ReadControl = 0x00020000;
    private const uint WriteDac = 0x00040000;
    private const uint Synchronize = 0x00100000;
    private const uint ProcessAllAccess = 0x001FFFFF;
    private const uint ThreadAllAccess = 0x001FFFFF;

    private const uint OwnerSecurityInformation = 0x00000001;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint Th32csSnapThread = 0x00000004;
    private const int ErrorInsufficientBuffer = 122;

    /// <summary>What the owning user keeps on the process: see it in Task Manager, wait on it, and end it.</summary>
    private const uint OwnerRetainedAccess =
        ProcessTerminate | ProcessQueryLimitedInformation | ReadControl | Synchronize;

    /// <summary>What the owning user keeps on threads: query basic info and wait, never suspend/hijack/APC.</summary>
    private const uint ThreadOwnerRetainedAccess =
        ThreadQueryLimitedInformation | ReadControl | Synchronize;

    internal static SecurityControlState Apply()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? user = identity.User;
            if (user is null) return SecurityControlState.NotEnforced;

            SecurityIdentifier expectedOwner = ExpectedOwnerOf(identity, user);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            // S-1-3-4 (OWNER RIGHTS). Present, it replaces the implicit READ_CONTROL|WRITE_DAC that
            // Windows grants an object owner, so the owning user cannot simply rewrite this DACL back.
            var ownerRights = new SecurityIdentifier("S-1-3-4");

            byte[] processDescriptor = BuildDescriptorBytes(expectedOwner, CreateExpectedAcl(system, user, ownerRights));
            if (!SetKernelObjectSecurity(GetCurrentProcess(), DaclSecurityInformation, processDescriptor))
            {
                return SecurityControlState.NotEnforced;
            }

            byte[] threadDescriptor = BuildDescriptorBytes(expectedOwner, CreateExpectedThreadAcl(system, user, ownerRights));
            if (!SetKernelObjectSecurity(GetCurrentThread(), DaclSecurityInformation, threadDescriptor))
            {
                return SecurityControlState.NotEnforced;
            }

            ApplyThreadDescriptorToProcessThreads(threadDescriptor);

            return StateOf(
                VerifyExpectedPolicy(GetCurrentProcess(), system, user, ownerRights, expectedOwner, ProcessAllAccess, OwnerRetainedAccess) &&
                VerifyExpectedPolicy(GetCurrentThread(), system, user, ownerRights, expectedOwner, ThreadAllAccess, ThreadOwnerRetainedAccess));
        }
        catch
        {
            return SecurityControlState.NotEnforced;
        }
    }

    /// <summary>
    /// Tightens the DACL on the current thread and any additional threads spawned after startup
    /// (for example ThreadPool inspection workers or WPF threads). Idempotent: already-locked threads
    /// simply deny WRITE_DAC and stay locked.
    /// </summary>
    internal static void LockProcessThreads()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? user = identity.User;
            if (user is null) return;

            SecurityIdentifier expectedOwner = ExpectedOwnerOf(identity, user);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var ownerRights = new SecurityIdentifier("S-1-3-4");
            byte[] threadDescriptor = BuildDescriptorBytes(expectedOwner, CreateExpectedThreadAcl(system, user, ownerRights));

            // Always try the current pseudo-handle first so the active thread is locked immediately.
            _ = SetKernelObjectSecurity(GetCurrentThread(), DaclSecurityInformation, threadDescriptor);
            ApplyThreadDescriptorToProcessThreads(threadDescriptor);
        }
        catch
        {
        }
    }

    private static byte[] BuildDescriptorBytes(SecurityIdentifier expectedOwner, RawAcl acl)
    {
        var descriptor = new RawSecurityDescriptor(
            ControlFlags.DiscretionaryAclPresent | ControlFlags.SelfRelative,
            owner: expectedOwner,
            group: null,
            systemAcl: null,
            discretionaryAcl: acl);

        byte[] binaryForm = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(binaryForm, 0);
        return binaryForm;
    }

    private static void ApplyThreadDescriptorToProcessThreads(byte[] threadDescriptor)
    {
        uint currentProcessId = unchecked((uint)Environment.ProcessId);
        uint currentThreadId = GetCurrentThreadId();
        IntPtr snapshot = CreateToolhelp32Snapshot(Th32csSnapThread, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1)) return;

        try
        {
            var entry = new ThreadEntry32 { Size = (uint)Marshal.SizeOf<ThreadEntry32>() };
            if (!Thread32First(snapshot, ref entry)) return;

            do
            {
                if (entry.OwnerProcessId == currentProcessId && entry.ThreadId != currentThreadId)
                {
                    IntPtr thread = OpenThread(WriteDac | ReadControl, false, entry.ThreadId);
                    if (thread != IntPtr.Zero)
                    {
                        try
                        {
                            _ = SetKernelObjectSecurity(thread, DaclSecurityInformation, threadDescriptor);
                        }
                        finally
                        {
                            _ = CloseHandle(thread);
                        }
                    }
                }

                entry.Size = (uint)Marshal.SizeOf<ThreadEntry32>();
            }
            while (Thread32Next(snapshot, ref entry));
        }
        finally
        {
            _ = CloseHandle(snapshot);
        }
    }

    /// <summary>
    /// Windows stamps a new object's owner from the token's <c>Owner</c> field, which is not always the
    /// user SID: an elevated token names the Administrators group instead. Comparing the read-back owner
    /// against that same field keeps the check exact, rather than reporting a correctly applied DACL as
    /// unenforced whenever the token's default owner is not the user.
    /// </summary>
    private static SecurityIdentifier ExpectedOwnerOf(WindowsIdentity identity, SecurityIdentifier user)
    {
        try { return identity.Owner ?? user; }
        catch { return user; }
    }

    /// <summary>Reads the complete expected policy back instead of accepting a merely restrictive DACL.</summary>
    internal static bool VerifyCurrentPolicy()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? user = identity.User;
            if (user is null) return false;

            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var ownerRights = new SecurityIdentifier("S-1-3-4");
            SecurityIdentifier expectedOwner = ExpectedOwnerOf(identity, user);

            return VerifyExpectedPolicy(GetCurrentProcess(), system, user, ownerRights, expectedOwner, ProcessAllAccess, OwnerRetainedAccess) &&
                   VerifyExpectedPolicy(GetCurrentThread(), system, user, ownerRights, expectedOwner, ThreadAllAccess, ThreadOwnerRetainedAccess);
        }
        catch
        {
            return false;
        }
    }

    private static RawAcl CreateExpectedAcl(
        SecurityIdentifier system,
        SecurityIdentifier user,
        SecurityIdentifier ownerRights) =>
        CreateThreeEntryAcl(system, user, ownerRights, ProcessAllAccess, OwnerRetainedAccess);

    private static RawAcl CreateExpectedThreadAcl(
        SecurityIdentifier system,
        SecurityIdentifier user,
        SecurityIdentifier ownerRights) =>
        CreateThreeEntryAcl(system, user, ownerRights, ThreadAllAccess, ThreadOwnerRetainedAccess);

    private static RawAcl CreateThreeEntryAcl(
        SecurityIdentifier system,
        SecurityIdentifier user,
        SecurityIdentifier ownerRights,
        uint systemMask,
        uint ownerRetainedMask)
    {
        var acl = new RawAcl(GenericAcl.AclRevision, 3);
        acl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)systemMask), system, false, null));
        acl.InsertAce(1, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)ownerRetainedMask), user, false, null));
        acl.InsertAce(2, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)ownerRetainedMask), ownerRights, false, null));
        return acl;
    }

    /// <summary>
    /// Proves on a synthetic descriptor that the owner comparison actually distinguishes the token's
    /// default owner from the user SID. The two are the same value for an ordinary launch, so nothing
    /// running under a normal token can tell a correct comparison from the mistaken one that reported an
    /// elevated process's correctly applied DACL as unenforced.
    /// </summary>
    internal static bool VerifyDistinctTokenOwnerModel()
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var user = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var tokenOwner = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var ownerRights = new SecurityIdentifier("S-1-3-4");
        var descriptor = new RawSecurityDescriptor(
            ControlFlags.DiscretionaryAclPresent | ControlFlags.SelfRelative,
            owner: tokenOwner,
            group: null,
            systemAcl: null,
            discretionaryAcl: CreateExpectedAcl(system, user, ownerRights));

        return MatchesExpectedPolicy(descriptor, system, user, ownerRights, tokenOwner, ProcessAllAccess, OwnerRetainedAccess) &&
               !MatchesExpectedPolicy(descriptor, system, user, ownerRights, user, ProcessAllAccess, OwnerRetainedAccess);
    }

    private static bool VerifyExpectedPolicy(
        IntPtr handle,
        SecurityIdentifier system,
        SecurityIdentifier user,
        SecurityIdentifier ownerRights,
        SecurityIdentifier expectedOwner,
        uint expectedSystemMask,
        uint expectedOwnerRetainedMask)
    {
        if (!TryReadSecurityDescriptor(handle, out RawSecurityDescriptor? descriptor) || descriptor is null) return false;
        return MatchesExpectedPolicy(descriptor, system, user, ownerRights, expectedOwner, expectedSystemMask, expectedOwnerRetainedMask);
    }

    private static bool MatchesExpectedPolicy(
        RawSecurityDescriptor descriptor,
        SecurityIdentifier system,
        SecurityIdentifier user,
        SecurityIdentifier ownerRights,
        SecurityIdentifier expectedOwner,
        uint expectedSystemMask,
        uint expectedOwnerRetainedMask)
    {
        if (descriptor.Owner != expectedOwner) return false;

        RawAcl? acl = descriptor.DiscretionaryAcl;
        if (acl is null || acl.Count != 3) return false;

        bool systemSeen = false;
        bool userSeen = false;
        bool ownerRightsSeen = false;

        foreach (GenericAce ace in acl)
        {
            if (ace is not CommonAce common) return false;
            if (common.AceQualifier != AceQualifier.AccessAllowed || common.AceFlags != AceFlags.None) return false;

            uint mask = unchecked((uint)common.AccessMask);
            if (common.SecurityIdentifier == system && !systemSeen && mask == expectedSystemMask)
            {
                systemSeen = true;
            }
            else if (common.SecurityIdentifier == user && !userSeen && mask == expectedOwnerRetainedMask)
            {
                userSeen = true;
            }
            else if (common.SecurityIdentifier == ownerRights && !ownerRightsSeen && mask == expectedOwnerRetainedMask)
            {
                ownerRightsSeen = true;
            }
            else
            {
                return false;
            }
        }

        return systemSeen && userSeen && ownerRightsSeen;
    }

    private static bool TryReadSecurityDescriptor(IntPtr handle, out RawSecurityDescriptor? descriptor)
    {
        descriptor = null;
        uint requestedInformation = OwnerSecurityInformation | DaclSecurityInformation;

        if (GetKernelObjectSecurity(handle, requestedInformation, null, 0, out uint required))
        {
            return false;
        }
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || required == 0)
        {
            return false;
        }

        byte[] buffer = new byte[required];
        if (!GetKernelObjectSecurity(handle, requestedInformation, buffer, required, out _))
        {
            return false;
        }

        descriptor = new RawSecurityDescriptor(buffer, 0);
        return descriptor.DiscretionaryAcl is not null;
    }

    private static SecurityControlState StateOf(bool enforced) =>
        enforced ? SecurityControlState.Enforced : SecurityControlState.NotEnforced;

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Thread32First(IntPtr snapshot, ref ThreadEntry32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Thread32Next(IntPtr snapshot, ref ThreadEntry32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint threadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetKernelObjectSecurity(
        IntPtr handle,
        uint securityInformation,
        byte[] securityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetKernelObjectSecurity(
        IntPtr handle,
        uint requestedInformation,
        byte[]? securityDescriptor,
        uint length,
        out uint lengthNeeded);

    [StructLayout(LayoutKind.Sequential)]
    private struct ThreadEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ThreadId;
        public uint OwnerProcessId;
        public int BasePriority;
        public int DeltaPriority;
        public uint Flags;
    }
}
