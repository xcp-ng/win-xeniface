/* Copyright (c) Rafal Wojdyla <omeg@invisiblethingslab.com>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms,
 * with or without modification, are permitted provided
 * that the following conditions are met:
 *
 * *   Redistributions of source code must retain the above
 *     copyright notice, this list of conditions and the
 *     following disclaimer.
 * *   Redistributions in binary form must reproduce the above
 *     copyright notice, this list of conditions and the
 *     following disclaimer in the documentation and/or other
 *     materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
 * CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "driver.h"
#include "ioctls.h"
#include "xeniface_ioctls.h"
#include "log.h"
#include "irp_queue.h"
#include "util.h"

#define GNTTAB_MAX_PAGES    (MAXULONG / PAGE_SIZE)

C_ASSERT(XENIFACE_GNTTAB_BATCH_COUNT_MAX == XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX);
C_ASSERT(XENIFACE_GNTTAB_MAPPING_COUNT_MAX == XENBUS_GNTTAB_MAP_COUNT_MAX);

#ifndef XENIFACE_GNTTAB_CLEANUP_TIMEOUT_SECONDS
#define XENIFACE_GNTTAB_CLEANUP_TIMEOUT_SECONDS 60
#endif

C_ASSERT(XENIFACE_GNTTAB_CLEANUP_TIMEOUT_SECONDS > 0);
C_ASSERT(XENIFACE_GNTTAB_CLEANUP_TIMEOUT_SECONDS <= MAXULONG);

#define GNTTAB_CLEANUP_TIMEOUT ((ULONGLONG)XENIFACE_GNTTAB_CLEANUP_TIMEOUT_SECONDS * 10000000)

_IRQL_requires_(PASSIVE_LEVEL)
_Ret_maybenull_
PXENIFACE_GNTTAB_CONTEXT
GnttabAllocateContext(
    _In_ PXENIFACE_FDO        Fdo
    )
{
    PXENIFACE_GNTTAB_CONTEXT  Context;

    Context = __AllocatePoolWithTag(NonPagedPool, sizeof(*Context), XENIFACE_POOL_TAG);
    if (Context != NULL) {
        Context->Process = PsGetCurrentProcess();
        ObReferenceObject(Context->Process);
        Fdo->GnttabContextCount++;
        KeClearEvent(&Fdo->GnttabContextsEmpty);
    }

    return Context;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
GnttabFreeContext(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    switch (Context->Type) {
    case XENIFACE_GNTTAB_CONTEXT_GRANT:
        break;

    case XENIFACE_GNTTAB_CONTEXT_MAP:
        ASSERT(Context->Map.Mapping == NULL);
        if (Context->Map.NotifyChannel != NULL)
            EvtchnDereference(Fdo, Context->Map.NotifyChannel);
        break;

    default:
        ASSERT(FALSE);
        break;
    }

    if (Context->CancelWorkItem != NULL)
        IoFreeWorkItem(Context->CancelWorkItem);

    ObDereferenceObject(Context->Process);
    RtlZeroMemory(Context, sizeof(*Context));
    __FreePoolWithTag(Context, XENIFACE_POOL_TAG);

    ASSERT(Fdo->GnttabContextCount != 0);
    if (--Fdo->GnttabContextCount == 0)
        KeSetEvent(&Fdo->GnttabContextsEmpty, IO_NO_INCREMENT, FALSE);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
GnttabCreateMap(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    return XENBUS_GNTTAB(CreateMapping, &Fdo->GnttabInterface,
                         Context->RemoteDomain, Context->NumberPages,
                         (Context->Flags & XENIFACE_GNTTAB_READONLY) != 0,
                         &Context->Map.Mapping);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
GnttabMapBatch(
    _In_ PXENIFACE_FDO                       Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT         Context,
    _In_reads_(Context->NumberPages) PULONG  References
    )
{
    NTSTATUS                                 Results[XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX];
    ULONG                                    Offset;
    ULONG                                    Count;
    NTSTATUS                                 Status;

    Status = GnttabCreateMap(Fdo, Context);
    if (!NT_SUCCESS(Status))
        return Status;

    for (Offset = 0; Offset < Context->NumberPages; Offset += Count) {
        Count = min(Context->NumberPages - Offset, XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX);
        Status = XENBUS_GNTTAB(MapForeignPages, &Fdo->GnttabInterface,
                               Context->Map.Mapping, Offset, Count, &References[Offset], Results);
        if (!NT_SUCCESS(Status))
            return Status; // ReleaseMap owns rollback, including this partial batch
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
GnttabCreateUserView(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    PHYSICAL_ADDRESS                  Address;
    NTSTATUS                          Status;

    Status = XENBUS_GNTTAB(GetMappingAddress, &Fdo->GnttabInterface,
                           Context->Map.Mapping, &Address);
    if (!NT_SUCCESS(Status) || Context->UserVa != NULL)
        return Status;

    Context->KernelVa = MmMapIoSpace(Address, Context->NumberPages * PAGE_SIZE, MmCached);
    if (Context->KernelVa == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    Context->Mdl = IoAllocateMdl(Context->KernelVa, Context->NumberPages * PAGE_SIZE, FALSE, FALSE, NULL);
    if (Context->Mdl == NULL) {
        Status = STATUS_NO_MEMORY;
        goto fail;
    }

    MmBuildMdlForNonPagedPool(Context->Mdl);

#pragma prefast(suppress:6320)
    try {
        Context->UserVa = MmMapLockedPagesSpecifyCache(Context->Mdl, UserMode,
                                                       MmCached, NULL, FALSE,
                                                       NormalPagePriority |
                                                       ((Context->Flags & XENIFACE_GNTTAB_READONLY) ? MdlMappingNoWrite : 0));
        Status = Context->UserVa != NULL ? STATUS_SUCCESS : STATUS_NO_MEMORY;
    } except (EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
    }

    if (NT_SUCCESS(Status))
        return Status;

    IoFreeMdl(Context->Mdl);
    Context->Mdl = NULL;
fail:
    MmUnmapIoSpace(Context->KernelVa, Context->NumberPages * PAGE_SIZE);
    Context->KernelVa = NULL;
    return Status;
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
GnttabUnmapView(
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    KAPC_STATE                        ApcState;
    BOOLEAN                           Attach = Context->UserVa != NULL && PsGetCurrentProcess() != Context->Process;

    if (Context->Map.NotifyOnCleanup && Context->KernelVa != NULL &&
        (Context->Flags & XENIFACE_GNTTAB_USE_NOTIFY_OFFSET)) {
        ((volatile CHAR *)Context->KernelVa)[Context->NotifyOffset] = 0;
        KeMemoryBarrier();
    }

    if (Attach)
        KeStackAttachProcess(Context->Process, &ApcState);

    if (Context->UserVa != NULL) {
        MmUnmapLockedPages(Context->UserVa, Context->Mdl);
        Context->UserVa = NULL;
    }

    if (Attach)
        KeUnstackDetachProcess(&ApcState);

    if (Context->Mdl != NULL) {
        IoFreeMdl(Context->Mdl);
        Context->Mdl = NULL;
    }

    if (Context->KernelVa != NULL) {
        MmUnmapIoSpace(Context->KernelVa, Context->NumberPages * PAGE_SIZE);
        Context->KernelVa = NULL;
    }
}

_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
GnttabUnmapBatch(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    NTSTATUS                          Results[XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX];
    NTSTATUS                          Status;
    NTSTATUS                          FirstError = STATUS_SUCCESS;
    ULONG                             Offset;
    ULONG                             Count;
    ULONG                             Index;
    ULONG                             Remaining = 0;

    for (Offset = 0; Offset < Context->NumberPages; Offset += Count) {
        Count = min(Context->NumberPages - Offset, XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX);
        // A xenbus batch failure may leave Results unmodified.
        for (Index = 0; Index < Count; Index++)
            Results[Index] = STATUS_UNSUCCESSFUL;
        Status = XENBUS_GNTTAB(UnmapForeignPages, &Fdo->GnttabInterface,
                               Context->Map.Mapping, Offset, Count, Results);
        if (!NT_SUCCESS(Status)) {
            if (NT_SUCCESS(FirstError))
                FirstError = Status;
            for (Index = 0; Index < Count; Index++) {
                if (!NT_SUCCESS(Results[Index]))
                    Remaining++;
            }
        }
        // Continue after errors. Xenbus invalidates handles for successfully
        // unmapped pages, so repeated  passes are safe.
    }

    // Reset the deadline only when the remaining page count decreases.
    if (Remaining < Context->Map.CleanupRemaining) {
        Context->Map.CleanupRemaining = Remaining;
        Context->Map.CleanupProgressTime = KeQueryUnbiasedInterruptTime();
    }

    Status = FirstError;
    if (NT_SUCCESS(Status)) {
        Status = XENBUS_GNTTAB(DestroyMapping, &Fdo->GnttabInterface, Context->Map.Mapping);
        if (NT_SUCCESS(Status))
            Context->Map.Mapping = NULL;
    }

    if (!NT_SUCCESS(Status) &&
        KeQueryUnbiasedInterruptTime() - Context->Map.CleanupProgressTime >= GNTTAB_CLEANUP_TIMEOUT)
        BUG("foreign mapping cleanup made no progress before deadline");

    return Status;
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
GnttabFinishMapCleanup(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    NTSTATUS                          Status;

    if (Context->Map.NotifyOnCleanup && (Context->Flags & XENIFACE_GNTTAB_USE_NOTIFY_PORT)) {
        // Legacy maps have no mapping ID and notify only while the original
        // channel is registered. Batched maps may send after owner close.
        Status = Context->Map.NotifyChannel != NULL ?
            EvtchnSend(Fdo, Context->Map.NotifyChannel, Context->Map.MappingId == 0) : STATUS_NOT_FOUND;

        if (!NT_SUCCESS(Status))
            Error("failed to notify port %lu: 0x%x\n", Context->NotifyPort, Status);
    }
    GnttabFreeContext(Fdo, Context);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
GnttabReleaseMap(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    NTSTATUS                          Status;

    GnttabUnmapView(Context);
    if (Context->Map.Mapping != NULL) {
        Context->Map.CleanupRemaining = Context->NumberPages;
        Context->Map.CleanupProgressTime = KeQueryUnbiasedInterruptTime();
        Status = GnttabUnmapBatch(Fdo, Context);
        if (!NT_SUCCESS(Status)) {
            // This context is no longer reachable by a client. Keep both its
            // mapping and interface lifetime until the retry thread finishes.
            Context->FileObject = NULL;
            Error("grant unmap failed: 0x%x; retaining mapping %llu for cleanup retry\n",
                  Status, Context->Map.MappingId);
            InsertTailList(&Fdo->GnttabRetryList, &Context->Entry);
            ThreadWake(Fdo->GnttabRetryThread);
            return;
        }
    }
    GnttabFinishMapCleanup(Fdo, Context);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
GnttabRetryThread(
    _In_ PXENIFACE_THREAD     Self,
    _In_ PVOID                Argument
    )
{
    PXENIFACE_FDO             Fdo = Argument;
    PKEVENT                   Event = ThreadGetEvent(Self);
    LARGE_INTEGER             Delay;
    PLIST_ENTRY               Entry, Next;
    PXENIFACE_GNTTAB_CONTEXT  Context;
    BOOLEAN                   Retry;

    Delay.QuadPart = -10000000; // One second between failed cleanup passes.
    Retry = FALSE;
    do {
        (VOID)KeWaitForSingleObject(Event, Executive, KernelMode, FALSE, Retry ? &Delay : NULL);
        KeClearEvent(Event);
        AcquireMutex(&Fdo->GnttabLock);
        for (Entry = Fdo->GnttabRetryList.Flink; Entry != &Fdo->GnttabRetryList; Entry = Next) {
            Next = Entry->Flink;
            Context = CONTAINING_RECORD(Entry, XENIFACE_GNTTAB_CONTEXT, Entry);
            if (NT_SUCCESS(GnttabUnmapBatch(Fdo, Context))) {
                RemoveEntryList(Entry);
                GnttabFinishMapCleanup(Fdo, Context);
            }
        }

        Retry = !IsListEmpty(&Fdo->GnttabRetryList);
        ReleaseMutex(&Fdo->GnttabLock);
    } while (!ThreadIsAlerted(Self) || Retry);
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
GnttabCleanup(
    _In_ PXENIFACE_FDO        Fdo,
    _In_opt_ PFILE_OBJECT     FileObject
    )
{
    PLIST_ENTRY               Entry, Next;
    PXENIFACE_GNTTAB_CONTEXT  Context;
    XENIFACE_GNTTAB_CONTEXT   Seek = {0};
    PIRP                      Irp;
    KAPC_STATE                ApcState;
    BOOLEAN                   Attach;
    PEPROCESS                 Process;

    AcquireMutex(&Fdo->GnttabLock);
    if (FileObject == NULL)
        Fdo->GnttabBusy = TRUE;

    for (Entry = Fdo->MappingList.Flink; Entry != &Fdo->MappingList; Entry = Next) {
        Next = Entry->Flink;
        Context = CONTAINING_RECORD(Entry, XENIFACE_GNTTAB_CONTEXT, Entry);
        if (FileObject != NULL && Context->FileObject != FileObject)
            continue;

        RemoveEntryList(Entry);
        GnttabReleaseMap(Fdo, Context);
    }

    Seek.Cleanup = TRUE;
    Seek.FileObject = FileObject;
    for (Seek.Type = XENIFACE_GNTTAB_CONTEXT_GRANT; Seek.Type <= XENIFACE_GNTTAB_CONTEXT_MAP; Seek.Type++) {
        while ((Irp = IoCsqRemoveNextIrp(&Fdo->IrpQueue, &Seek)) != NULL) {
            Context = Irp->Tail.Overlay.DriverContext[0];
            Process = Context->Process;
            Attach = PsGetCurrentProcess() != Process;
            if (Attach) {
                ObReferenceObject(Process);
                KeStackAttachProcess(Process, &ApcState);
            }

            if (Context->Type == XENIFACE_GNTTAB_CONTEXT_GRANT) {
                GnttabFreeGrant(Fdo, Context);
                IoFreeWorkItem(Irp->Tail.Overlay.DriverContext[1]);
            } else {
                GnttabFreeMap(Fdo, Context);
            }

            if (Attach) {
                KeUnstackDetachProcess(&ApcState);
                ObDereferenceObject(Process);
            }

            Irp->IoStatus.Status = STATUS_CANCELLED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
        }
    }
    ReleaseMutex(&Fdo->GnttabLock);

    if (FileObject == NULL) {
        // Keep the provider interfaces alive until deferred cleanup finishes.
        // The retry thread needs GnttabLock, so wait with the mutex released.
        (VOID)KeWaitForSingleObject(&Fdo->GnttabContextsEmpty, Executive, KernelMode, FALSE, NULL);
        // The last cleanup signals while holding GnttabLock. Join that critical
        // section before the FDO can tear down the lock or its provider interfaces.
        AcquireMutex(&Fdo->GnttabLock);
        ASSERT(Fdo->GnttabContextCount == 0);
        ReleaseMutex(&Fdo->GnttabLock);
    }
}

_IRQL_requires_(PASSIVE_LEVEL)
_Ret_maybenull_
static PXENIFACE_GNTTAB_CONTEXT
GnttabFindMapping(
    _In_ PXENIFACE_FDO        Fdo,
    _In_ ULONGLONG            Id,
    _In_opt_ PFILE_OBJECT     FileObject
    )
{
    PLIST_ENTRY               Entry;
    PXENIFACE_GNTTAB_CONTEXT  Context;

    for (Entry = Fdo->MappingList.Flink; Entry != &Fdo->MappingList; Entry = Entry->Flink) {
        Context = CONTAINING_RECORD(Entry, XENIFACE_GNTTAB_CONTEXT, Entry);
        if (Context->Map.MappingId == Id && Context->FileObject == FileObject &&
            Context->Process == PsGetCurrentProcess())
            return Context;
    }
    return NULL;
}

_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
GnttabAllocateMappingContext(
    _In_ PXENIFACE_FDO                            Fdo,
    _In_ const XENIFACE_GNTTAB_CREATE_MAPPING_IN  *In,
    _In_opt_ PFILE_OBJECT                         FileObject,
    _Out_ PXENIFACE_GNTTAB_CONTEXT                *ContextOut
    )
{
    PXENIFACE_GNTTAB_CONTEXT                      Context;

    *ContextOut = NULL;
    if (In->NumberPages == 0 || In->NumberPages > XENBUS_GNTTAB_MAP_COUNT_MAX ||
        In->Reserved != 0 || Fdo->LastMappingId == MAXULONGLONG ||
        (In->Flags & ~(XENIFACE_GNTTAB_READONLY | XENIFACE_GNTTAB_USE_NOTIFY_OFFSET |
                       XENIFACE_GNTTAB_USE_NOTIFY_PORT)))
        return STATUS_INVALID_PARAMETER;

    if ((In->Flags & XENIFACE_GNTTAB_USE_NOTIFY_OFFSET) &&
        (In->NotifyOffset >= In->NumberPages * PAGE_SIZE ||
         (In->Flags & XENIFACE_GNTTAB_READONLY)))
        return STATUS_INVALID_PARAMETER;

    Context = GnttabAllocateContext(Fdo);
    if (Context == NULL)
        return STATUS_NO_MEMORY;

    Context->Type = XENIFACE_GNTTAB_CONTEXT_MAP;
    Context->FileObject = FileObject;
    Context->RemoteDomain = In->RemoteDomain;
    Context->NumberPages = In->NumberPages;
    Context->Flags = In->Flags;
    Context->NotifyOffset = In->NotifyOffset;
    Context->NotifyPort = In->NotifyPort;
    if (In->Flags & XENIFACE_GNTTAB_USE_NOTIFY_PORT) {
        Context->Map.NotifyChannel = EvtchnReference(Fdo, In->NotifyPort, FileObject);
        if (Context->Map.NotifyChannel == NULL) {
            GnttabFreeContext(Fdo, Context);
            return STATUS_NOT_FOUND;
        }
    }

    // Enable notifications only when the request returns a valid mapping.
    *ContextOut = Context;
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabCreateMapping(
    _In_ PXENIFACE_FDO                 Fdo,
    _Inout_ PVOID                      Buffer,
    _In_ ULONG                         InLen,
    _In_ ULONG                         OutLen,
    _In_opt_ PFILE_OBJECT              FileObject,
    _Out_ PULONG_PTR                   Info
    )
{
    XENIFACE_GNTTAB_CREATE_MAPPING_IN  *Create = Buffer;
    XENIFACE_GNTTAB_MAPPING_ID         *Out = Buffer;
    PXENIFACE_GNTTAB_CONTEXT           Context;
    NTSTATUS                           Status;

    *Info = 0;
    if (InLen != sizeof(*Create) || OutLen != sizeof(*Out))
        return STATUS_INVALID_BUFFER_SIZE;

    Status = GnttabAllocateMappingContext(Fdo, Create, FileObject, &Context);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = GnttabCreateMap(Fdo, Context);
    if (!NT_SUCCESS(Status)) {
        GnttabFreeContext(Fdo, Context);
        return Status;
    }

    Context->Map.MappingId = ++Fdo->LastMappingId;
    Context->Map.NotifyOnCleanup = TRUE;
    InsertTailList(&Fdo->MappingList, &Context->Entry);
    Out->Id = Context->Map.MappingId;
    *Info = sizeof(*Out);
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
GnttabProcessBatch(
    _In_ PXENIFACE_FDO              Fdo,
    _Inout_ PVOID                   Buffer,
    _In_ ULONG                      InLen,
    _In_ ULONG                      OutLen,
    _In_opt_ PFILE_OBJECT           FileObject,
    _Out_ PULONG_PTR                Info,
    _In_ BOOLEAN                    MapPages
    )
{
    XENIFACE_GNTTAB_MAP_BATCH_IN    *Map = Buffer;
    XENIFACE_GNTTAB_UNMAP_BATCH_IN  *Unmap = Buffer;
    XENIFACE_GNTTAB_BATCH_OUT       *Out = Buffer;
    PXENIFACE_GNTTAB_CONTEXT        Context;
    NTSTATUS                        Status;
    NTSTATUS                        Results[XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX];
    ULONG                           Count, Offset, Size;
    ULONGLONG                       Id;

    *Info = 0;
    if (InLen < sizeof(*Unmap))
        return STATUS_INVALID_BUFFER_SIZE;

    Id = Unmap->Id;
    Offset = Unmap->Offset;
    Count = Unmap->NumberPages;
    if (Count == 0 || Count > XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX)
        return STATUS_INVALID_PARAMETER;

    Size = (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_BATCH_OUT, Results[Count]);
    if (OutLen != Size || InLen != (MapPages ?
        (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_MAP_BATCH_IN, References[Count]) : sizeof(*Unmap)))
        return STATUS_INVALID_BUFFER_SIZE;

    Context = GnttabFindMapping(Fdo, Id, FileObject);
    if (Context == NULL)
        return STATUS_NOT_FOUND;

    if (Offset >= Context->NumberPages || Count > Context->NumberPages - Offset)
        return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(Results, Count * sizeof(Results[0]));
    if (MapPages) {
        Status = XENBUS_GNTTAB(MapForeignPages, &Fdo->GnttabInterface,
                               Context->Map.Mapping, Offset, Count, Map->References, Results);
    } else {
        GnttabUnmapView(Context);
        Status = XENBUS_GNTTAB(UnmapForeignPages, &Fdo->GnttabInterface,
                               Context->Map.Mapping, Offset, Count, Results);
    }

    Out->Status = Status;
    RtlCopyMemory(Out->Results, Results, Count * sizeof(Results[0]));
    *Info = Size;
    // Potential page errors are in Results.
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabMapBatch(
    _In_ PXENIFACE_FDO     Fdo,
    _Inout_ PVOID          Buffer,
    _In_ ULONG             InLen,
    _In_ ULONG             OutLen,
    _In_opt_ PFILE_OBJECT  FileObject,
    _Out_ PULONG_PTR       Info
    )
{
    return GnttabProcessBatch(Fdo, Buffer, InLen, OutLen, FileObject, Info, TRUE);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabCreateUserView(
    _In_ PXENIFACE_FDO                    Fdo,
    _Inout_ PVOID                         Buffer,
    _In_ ULONG                            InLen,
    _In_ ULONG                            OutLen,
    _In_opt_ PFILE_OBJECT                 FileObject,
    _Out_ PULONG_PTR                      Info
    )
{
    XENIFACE_GNTTAB_MAPPING_ID            *In = Buffer;
    XENIFACE_GNTTAB_CREATE_USER_VIEW_OUT  *Out = Buffer;
    PXENIFACE_GNTTAB_CONTEXT              Context;
    NTSTATUS                              Status;

    *Info = 0;
    if (InLen != sizeof(*In) || OutLen != sizeof(*Out))
        return STATUS_INVALID_BUFFER_SIZE;

    Context = GnttabFindMapping(Fdo, In->Id, FileObject);
    if (Context == NULL)
        return STATUS_NOT_FOUND;

    Status = GnttabCreateUserView(Fdo, Context);
    if (NT_SUCCESS(Status)) {
        Out->Address = (ULONGLONG)Context->UserVa;
        *Info = sizeof(*Out);
    }

    return Status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabUnmapBatch(
    _In_ PXENIFACE_FDO     Fdo,
    _Inout_ PVOID          Buffer,
    _In_ ULONG             InLen,
    _In_ ULONG             OutLen,
    _In_opt_ PFILE_OBJECT  FileObject,
    _Out_ PULONG_PTR       Info
    )
{
    return GnttabProcessBatch(Fdo, Buffer, InLen, OutLen, FileObject, Info, FALSE);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabDestroyMapping(
    _In_ PXENIFACE_FDO          Fdo,
    _In_ PVOID                  Buffer,
    _In_ ULONG                  InLen,
    _In_ ULONG                  OutLen,
    _In_opt_ PFILE_OBJECT       FileObject
    )
{
    XENIFACE_GNTTAB_MAPPING_ID  *In = Buffer;
    PXENIFACE_GNTTAB_CONTEXT    Context;
    NTSTATUS                    Status;

    if (InLen != sizeof(*In) || OutLen != 0)
        return STATUS_INVALID_BUFFER_SIZE;

    Context = GnttabFindMapping(Fdo, In->Id, FileObject);
    if (Context == NULL)
        return STATUS_NOT_FOUND;

    Status = XENBUS_GNTTAB(DestroyMapping, &Fdo->GnttabInterface, Context->Map.Mapping);
    if (NT_SUCCESS(Status)) {
        Context->Map.Mapping = NULL;
        RemoveEntryList(&Context->Entry);
        GnttabFinishMapCleanup(Fdo, Context);
    }

    return Status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabMapPages(
    _In_ PXENIFACE_FDO             Fdo,
    _Inout_ PVOID                  Buffer,
    _In_ ULONG                     InLen,
    _In_ ULONG                     OutLen,
    _In_opt_ PFILE_OBJECT          FileObject,
    _Out_ PULONG_PTR               Info
    )
{
    XENIFACE_GNTTAB_MAP_PAGES_IN   *Pages = Buffer;
    XENIFACE_GNTTAB_MAP_PAGES_OUT  *Out = Buffer;
    PXENIFACE_GNTTAB_CONTEXT       Context;
    NTSTATUS                       Status;
    ULONG                          Count;

    *Info = 0;
    if (InLen < (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_MAP_PAGES_IN, References) || OutLen != sizeof(*Out))
        return STATUS_INVALID_BUFFER_SIZE;

    Count = Pages->Mapping.NumberPages;
    if (Count == 0 || Count > XENBUS_GNTTAB_MAP_BATCH_COUNT_MAX)
        return STATUS_INVALID_PARAMETER;

    if (InLen != (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_MAP_PAGES_IN, References[Count]))
        return STATUS_INVALID_BUFFER_SIZE;

    Status = GnttabAllocateMappingContext(Fdo, &Pages->Mapping, FileObject, &Context);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = GnttabMapBatch(Fdo, Context, Pages->References);
    if (NT_SUCCESS(Status))
        Status = GnttabCreateUserView(Fdo, Context);

    if (!NT_SUCCESS(Status)) {
        GnttabReleaseMap(Fdo, Context);
        return Status;
    }

    Context->Map.MappingId = ++Fdo->LastMappingId;
    Context->Map.NotifyOnCleanup = TRUE;
    InsertTailList(&Fdo->MappingList, &Context->Entry);
    Out->Id = Context->Map.MappingId;
    Out->Address = (ULONGLONG)Context->UserVa;
    *Info = sizeof(*Out);
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IoctlGnttabUnmapPages(
    _In_ PXENIFACE_FDO          Fdo,
    _In_ PVOID                  Buffer,
    _In_ ULONG                  InLen,
    _In_ ULONG                  OutLen,
    _In_opt_ PFILE_OBJECT       FileObject
    )
{
    XENIFACE_GNTTAB_MAPPING_ID  *In = Buffer;
    PXENIFACE_GNTTAB_CONTEXT    Context;

    if (InLen != sizeof(*In) || OutLen != 0)
        return STATUS_INVALID_BUFFER_SIZE;

    Context = GnttabFindMapping(Fdo, In->Id, FileObject);
    if (Context == NULL)
        return STATUS_NOT_FOUND;

    RemoveEntryList(&Context->Entry);
    GnttabReleaseMap(Fdo, Context);
    return STATUS_SUCCESS;
}

// Complete a canceled gnttab IRP, cleanup associated grant/map.
_Function_class_(IO_WORKITEM_ROUTINE)
VOID
CompleteGnttabIrp(
    _In_ PDEVICE_OBJECT         DeviceObject,
    _In_opt_ PVOID              Context
    )
{
    PXENIFACE_DX                Dx = (PXENIFACE_DX)DeviceObject->DeviceExtension;
    PXENIFACE_FDO               Fdo = Dx->Fdo;
    PIRP                        Irp = Context;
    PXENIFACE_GNTTAB_CONTEXT    GnttabContext;
    PIO_WORKITEM                CancelWorkItem;
    PEPROCESS                   Process;
    KAPC_STATE                  ApcState;
    BOOLEAN                     ChangeProcess;

    ASSERT(Context != NULL);

    GnttabContext = Irp->Tail.Overlay.DriverContext[0];
    CancelWorkItem = Irp->Tail.Overlay.DriverContext[1];
    Process = GnttabContext->Process;

    // The context is freed before we detach, so hold another process reference.
    ObReferenceObject(Process);

    // We are not guaranteed to be in the context of the process that initiated the IRP,
    // but we need to be there to unmap memory.
    ChangeProcess = PsGetCurrentProcess() != Process;
    if (ChangeProcess) {
        Trace("Changing process from %p to %p\n", PsGetCurrentProcess(), Process);
        KeStackAttachProcess(Process, &ApcState);
    }

    Trace("Irp %p, Process %p, Id %lu, Type %d, IRQL %d\n",
          Irp, GnttabContext->Process, GnttabContext->RequestId, GnttabContext->Type, KeGetCurrentIrql());

    GnttabContext->CancelWorkItem = NULL; // The callback owns this work item now.
    AcquireMutex(&Fdo->GnttabLock);

    switch (GnttabContext->Type) {

    case XENIFACE_GNTTAB_CONTEXT_GRANT:
        GnttabFreeGrant(Fdo, GnttabContext);
        break;

    case XENIFACE_GNTTAB_CONTEXT_MAP:
        GnttabFreeMap(Fdo, GnttabContext);
        break;

    default:
        ASSERT(FALSE);
    }

    ReleaseMutex(&Fdo->GnttabLock);

    if (ChangeProcess)
        KeUnstackDetachProcess(&ApcState);

    ObDereferenceObject(Process);
    IoFreeWorkItem(CancelWorkItem);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

_Acquires_exclusive_lock_(((PXENIFACE_FDO)Argument)->GnttabCacheLock)
_IRQL_requires_(DISPATCH_LEVEL)
VOID
GnttabAcquireLock(
    _In_ PVOID      Argument
    )
{
    PXENIFACE_FDO   Fdo = Argument;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    KeAcquireSpinLockAtDpcLevel(&Fdo->GnttabCacheLock);
}

_Releases_exclusive_lock_(((PXENIFACE_FDO)Argument)->GnttabCacheLock)
_IRQL_requires_(DISPATCH_LEVEL)
VOID
GnttabReleaseLock(
    _In_ PVOID      Argument
    )
{
    PXENIFACE_FDO   Fdo = Argument;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    KeReleaseSpinLockFromDpcLevel(&Fdo->GnttabCacheLock);
}

_Requires_lock_not_held_(Fdo->IrpQueueLock)
static
PIRP
FindGnttabIrp(
    _In_ PXENIFACE_FDO              Fdo,
    _In_ PXENIFACE_GNTTAB_CONTEXT   Context
    )
{
    KIRQL                           Irql;
    PIRP                            Irp;

    CsqAcquireLock(&Fdo->IrpQueue, &Irql);
    Irp = CsqPeekNextIrp(&Fdo->IrpQueue, NULL, Context);
    CsqReleaseLock(&Fdo->IrpQueue, Irql);
    return Irp;
}

// Undo (possibly partially done) sharing, free/clear associated context fields.
// Does not trigger notifications if the flags are set.
static
void
GnttabStopSharing(
    _In_ PXENIFACE_FDO                  Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT    Context,
    _In_ ULONG                          NumberPages
)
{
    NTSTATUS                            status;

    if (Context->Grants != NULL) {
        for (ULONG Page = 0; Page < NumberPages; Page++) {
            status = XENBUS_GNTTAB(RevokeForeignAccess,
                                   &Fdo->GnttabInterface,
                                   Fdo->GnttabCache,
                                   FALSE,
                                   Context->Grants[Page]);
            ASSERT(NT_SUCCESS(status));
        }

        RtlZeroMemory(Context->Grants, Context->NumberPages * sizeof(Context->Grants[0]));
        __FreePoolWithTag(Context->Grants, XENIFACE_POOL_TAG);
        Context->Grants = NULL;
    }

    if (Context->Mdl != NULL) {
        if (Context->KernelVa != NULL) {
            // driver-allocated memory
            MmUnmapLockedPages(Context->UserVa, Context->Mdl);
        } else {
            // user-supplied memory
            try {
                MmUnlockPages(Context->Mdl);
            } except(EXCEPTION_EXECUTE_HANDLER) {
                Error("Failed to unlock user pages: 0x%x\n", GetExceptionCode());
                // this shouldn't happen and will BSOD the system when the user process exits with locked pages
            }
        }

        IoFreeMdl(Context->Mdl);
        Context->Mdl = NULL;
    }

    if (Context->KernelVa != NULL) {
        __FreePoolWithTag(Context->KernelVa, XENIFACE_POOL_TAG);
        Context->KernelVa = NULL;
    }
}

static
NTSTATUS
GnttabPermitForeignAccess(
    _In_ PXENIFACE_FDO                  Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT    Context
    )
{
    NTSTATUS                            Status;
    ULONG                               Page = 0;
    size_t                              GrantsSize = 0;
    ULONG                               SharedSize = 0;

    Trace("> RemoteDomain %d, UserVa %p, NumberPages %lu, Flags 0x%x, Offset 0x%x, Port %d, Process %p, Id %lu\n",
          Context->RemoteDomain, Context->UserVa, Context->NumberPages, Context->Flags,
          Context->NotifyOffset, Context->NotifyPort, Context->Process, Context->RequestId);

    // Check if the request ID/address is unique for this process.
    // This doesn't protect us from simultaneous requests with the same ID arriving here
    // but another check for duplicate ID is performed when the context/IRP is queued at the end.
    // Ideally we would lock the whole section but that's not really an option since we touch user memory.
    Status = STATUS_INVALID_PARAMETER;
    if (FindGnttabIrp(Fdo, Context) != NULL)
        goto fail1;

    GrantsSize = Context->NumberPages * sizeof(PXENBUS_GNTTAB_ENTRY);
    SharedSize = Context->NumberPages * PAGE_SIZE;
    Status = STATUS_NO_MEMORY;
    Context->Grants = __AllocatePoolWithTag(NonPagedPool, GrantsSize, XENIFACE_POOL_TAG);
    if (Context->Grants == NULL)
        goto fail2;

    if (Context->UserVa == NULL) {
        // sharing driver-allocated pages
        Status = STATUS_NO_MEMORY;
        Context->KernelVa = __AllocatePoolWithTag(NonPagedPool, SharedSize, XENIFACE_POOL_TAG);
        if (Context->KernelVa == NULL)
            goto fail3;

        Context->Mdl = IoAllocateMdl(Context->KernelVa, SharedSize, FALSE, FALSE, NULL);
        if (Context->Mdl == NULL)
            goto fail4;

        MmBuildMdlForNonPagedPool(Context->Mdl);
        ASSERT(MmGetMdlByteCount(Context->Mdl) == SharedSize);
    } else {
        // sharing existing memory
        Context->KernelVa = NULL;
        Context->Mdl = IoAllocateMdl(Context->UserVa, SharedSize, FALSE, FALSE, NULL);
        if (Context->Mdl == NULL)
            goto fail4;

        try {
            MmProbeAndLockPages(Context->Mdl,
                                UserMode,
                                (Context->Flags & XENIFACE_GNTTAB_READONLY) != 0 ? IoReadAccess : IoWriteAccess);
        } except(EXCEPTION_EXECUTE_HANDLER) {
            Status = GetExceptionCode();
            Error("Failed to lock user pages: 0x%x\n", Status);
            goto fail5;
        }
    }

    // perform sharing
    for (Page = 0; Page < Context->NumberPages; Page++) {
        Status = XENBUS_GNTTAB(PermitForeignAccess,
                               &Fdo->GnttabInterface,
                               Fdo->GnttabCache,
                               FALSE,
                               Context->RemoteDomain,
                               MmGetMdlPfnArray(Context->Mdl)[Page],
                               (Context->Flags & XENIFACE_GNTTAB_READONLY) != 0,
                               &(Context->Grants[Page]));
#if DBG
        Info("Grants[%lu] = %p\n", Page, Context->Grants[Page]);
#endif
        if (!NT_SUCCESS(Status))
            goto fail6;
    }

    if (Context->KernelVa != NULL) {
        // map driver-allocated memory into user mode
#pragma prefast(suppress:6320) // we want to catch all exceptions
        try {
            Context->UserVa = MmMapLockedPagesSpecifyCache(Context->Mdl,
                                                           UserMode,
                                                           MmCached,
                                                           NULL,
                                                           FALSE,
                                                           NormalPagePriority);
        } except (EXCEPTION_EXECUTE_HANDLER) {
            Status = GetExceptionCode();
            goto fail6;
        }
    }

    Trace("< Context %p, KernelVa %p, UserVa %p\n",
          Context, Context->KernelVa, Context->UserVa);

    return STATUS_SUCCESS;

fail6:
    Error("Fail6\n");

    for (ULONG Revoke = 0; Revoke < Page; Revoke++) {
        XENBUS_GNTTAB(RevokeForeignAccess,
                      &Fdo->GnttabInterface,
                      Fdo->GnttabCache,
                      FALSE,
                      Context->Grants[Revoke]);
    }

    if (Context->KernelVa == NULL) {
        try {
            MmUnlockPages(Context->Mdl);
        } except(EXCEPTION_EXECUTE_HANDLER) {
            Error("Failed to unlock user pages: 0x%x\n", GetExceptionCode());
        }
    }

fail5:
    Error("Fail5\n");

    IoFreeMdl(Context->Mdl);
    Context->Mdl = NULL;

fail4:
    Error("Fail4\n");

    if (Context->KernelVa != NULL) {
        __FreePoolWithTag(Context->KernelVa, XENIFACE_POOL_TAG);
        Context->KernelVa = NULL;
    }

fail3:
    Error("Fail3\n");

    __FreePoolWithTag(Context->Grants, XENIFACE_POOL_TAG);
    Context->Grants = NULL;

fail2:
    Error("Fail2\n");

fail1:
    Error("Fail1 (%08x)\n", Status);
    return Status;
}

DECLSPEC_NOINLINE
NTSTATUS
IoctlGnttabPermitForeignAccess(
    _In_ PXENIFACE_FDO                              Fdo,
    _In_ PVOID                                      Buffer,
    _In_ ULONG                                      InLen,
    _In_ ULONG                                      OutLen,
    _Inout_ PIRP                                    Irp
    )
{
    NTSTATUS                                        Status;
    PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN       In1 = NULL;
    PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN_V2    In = NULL;
    // XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT_V2 is the same as XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT
    PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT Out = Irp->UserBuffer;
    PXENIFACE_GNTTAB_CONTEXT Context;
    ULONG Page;
    ULONG OutputSize;
    ULONG ControlCode = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.IoControlCode;

    Status = STATUS_INVALID_BUFFER_SIZE;
    if ((InLen != sizeof(XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN) && ControlCode == IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS)
        || (InLen != sizeof(XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN_V2) && ControlCode == IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_V2))
        goto fail1;

    // This IOCTL uses METHOD_NEITHER so we directly access user memory.
    if (ControlCode == IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS) {
        // legacy IOCTL, convert the input to v2
        Status = __CaptureUserBuffer(Buffer, InLen, (PVOID *)&In1);
        if (!NT_SUCCESS(Status))
            goto fail2;

        Status = STATUS_NO_MEMORY;
        In = __AllocatePoolWithTag(NonPagedPool, sizeof(*In), XENIFACE_POOL_TAG);
        if (!In)
            goto fail3;

        In->RemoteDomain = In1->RemoteDomain;
        In->Address = NULL;
        In->NumberPages = In1->NumberPages;
        In->Flags = In1->Flags;
        In->NotifyOffset = In1->NotifyOffset;
        In->NotifyPort = In1->NotifyPort;
    } else {
        Status = __CaptureUserBuffer(Buffer, InLen, (PVOID *)&In);
        if (!NT_SUCCESS(Status))
            goto fail2;
    }

    Status = STATUS_INVALID_PARAMETER;
    if (In->NumberPages == 0 ||
        In->NumberPages > GNTTAB_MAX_PAGES ||
        BYTE_OFFSET(In->Address) != 0) {
        goto fail4;
    }

    if ((In->Flags & XENIFACE_GNTTAB_USE_NOTIFY_OFFSET) &&
        (In->NotifyOffset >= In->NumberPages * PAGE_SIZE)) {
        goto fail5;
    }

    Status = STATUS_INVALID_BUFFER_SIZE;
    OutputSize = (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT, References)
        + In->NumberPages * sizeof(ULONG);
    if (OutLen < OutputSize)
        goto fail6;

    Status = STATUS_NO_MEMORY;
    Context = GnttabAllocateContext(Fdo);
    if (Context == NULL)
        goto fail7;

    Context->Type = XENIFACE_GNTTAB_CONTEXT_GRANT;
    Context->FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    Context->RemoteDomain = In->RemoteDomain;
    Context->UserVa = In->Address;
    Context->NumberPages = In->NumberPages;
    Context->Flags = In->Flags;
    Context->NotifyOffset = In->NotifyOffset;
    Context->NotifyPort = In->NotifyPort;

    __FreeCapturedBuffer(In);
    In = NULL;

    if (ControlCode == IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS) {
        ASSERT3P(In1, !=, NULL);
        Context->UseRequestId = TRUE;
        Context->RequestId = In1->RequestId;
        __FreeCapturedBuffer(In1);
        In1 = NULL;
    } else {
        Context->UseRequestId = FALSE;
        Context->RequestId = 0;
    }

    Status = GnttabPermitForeignAccess(Fdo, Context);
    if (!NT_SUCCESS(Status))
        goto fail8;

    Trace("< Context %p, Irp %p, KernelVa %p, UserVa %p\n",
          Context, Irp, Context->KernelVa, Context->UserVa);

    // Pass the result to user mode.
#pragma prefast(suppress: 6320) // we want to catch all exceptions
    try {
        ProbeForWrite(Out, OutputSize, 1);
        Out->Address = Context->UserVa;

        for (Page = 0; Page < Context->NumberPages; Page++) {
            Out->References[Page] = XENBUS_GNTTAB(GetReference,
                                                  &Fdo->GnttabInterface,
                                                  Context->Grants[Page]);
        }
    } except(EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
        Error("Exception 0x%lx while probing/writing output buffer at %p, size 0x%lx\n", Status, Out, OutputSize);
        goto fail9;
    }

    // Insert the IRP/context into the pending queue.
    // This also checks (again) if the request ID/address is unique for the calling process.
    // Pre-allocate the cancel work item now (PASSIVE_LEVEL) so CsqCompleteCanceledIrp
    // doesn't need to allocate at DISPATCH_LEVEL.
    Irp->Tail.Overlay.DriverContext[0] = Context;
    Irp->Tail.Overlay.DriverContext[1] = IoAllocateWorkItem(Fdo->Dx->DeviceObject);

    Status = STATUS_INSUFFICIENT_RESOURCES;
    if (Irp->Tail.Overlay.DriverContext[1] == NULL)
        goto fail10;

    Status = IoCsqInsertIrpEx(&Fdo->IrpQueue, Irp, NULL, Context);
    if (!NT_SUCCESS(Status))
        goto fail11;

    return STATUS_PENDING;

fail11:
    Error("Fail11\n");
    IoFreeWorkItem(Irp->Tail.Overlay.DriverContext[1]);

fail10:
    Error("Fail10\n");

fail9:
    Error("Fail9\n");
    GnttabStopSharing(Fdo, Context, Context->NumberPages);

fail8:
    Error("Fail8\n");
    GnttabFreeContext(Fdo, Context);

fail7:
    Error("Fail7\n");

fail6:
    Error("Fail6\n");

fail5:
    Error("Fail5\n");

fail4:
    Error("Fail4\n");
    __FreeCapturedBuffer(In);

fail3:
    Error("Fail3\n");
    __FreeCapturedBuffer(In1); // NULL-safe

fail2:
    Error("Fail2\n");

fail1:
    Error("Fail1 (%08x)\n", Status);
    return Status;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
GnttabFreeGrant(
    _In_ PXENIFACE_FDO                  Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT    Context
)
{
    NTSTATUS                            status;

    Trace("Context %p\n", Context);

    ASSERT(Context->Type == XENIFACE_GNTTAB_CONTEXT_GRANT);
    ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);

    if (Context->Flags & XENIFACE_GNTTAB_USE_NOTIFY_OFFSET) {
        if (Context->KernelVa != NULL) {
            ((PCHAR)Context->KernelVa)[Context->NotifyOffset] = 0;
        } else {
#pragma prefast(suppress:6320)
            try {
                ((PCHAR)Context->UserVa)[Context->NotifyOffset] = 0;
            } except(EXCEPTION_EXECUTE_HANDLER) {
                Error("Failed to write notify offset 0x%x: 0x%x\n",
                      Context->NotifyOffset, GetExceptionCode());
            }
        }
    }

    if (Context->Flags & XENIFACE_GNTTAB_USE_NOTIFY_PORT) {
        status = EvtchnNotify(Fdo, Context->NotifyPort, NULL);

        if (!NT_SUCCESS(status)) // non-fatal, we must free memory
            Error("failed to notify port %lu: 0x%x\n", Context->NotifyPort, status);
    }

    GnttabStopSharing(Fdo, Context, Context->NumberPages);

    GnttabFreeContext(Fdo, Context);
}

DECLSPEC_NOINLINE
NTSTATUS
IoctlGnttabRevokeForeignAccess(
    _In_ PXENIFACE_FDO          Fdo,
    _In_ PVOID                  Buffer,
    _In_ ULONG                  InLen,
    _In_ ULONG                  OutLen,
    _In_ ULONG                  ControlCode
    )
{
    NTSTATUS                    Status;
    XENIFACE_GNTTAB_CONTEXT     SeekContext = {0};
    PIRP                        PendingIrp;
    PXENIFACE_GNTTAB_CONTEXT    Context = NULL;

    UNREFERENCED_PARAMETER(OutLen);

    Status = STATUS_INVALID_BUFFER_SIZE;

    SeekContext.Type = XENIFACE_GNTTAB_CONTEXT_GRANT;
    SeekContext.Process = PsGetCurrentProcess();

    if (ControlCode == IOCTL_XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS) {
        if (InLen != sizeof(XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN))
            goto fail1;

        SeekContext.UseRequestId = TRUE;
        SeekContext.RequestId = ((PXENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN)Buffer)->RequestId;
        Trace("> Process %p, Id %lu\n", SeekContext.Process, SeekContext.RequestId);
    } else {
        if (InLen != sizeof(XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN_V2))
            goto fail1;

        SeekContext.UseRequestId = FALSE;
        SeekContext.UserVa = ((PXENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN_V2)Buffer)->Address;
        Trace("> Process %p, Address %p\n", SeekContext.Process, SeekContext.UserVa);
    }

    Status = STATUS_NOT_FOUND;
    PendingIrp = IoCsqRemoveNextIrp(&Fdo->IrpQueue, &SeekContext);
    if (PendingIrp == NULL)
        goto fail2;

    Context = PendingIrp->Tail.Overlay.DriverContext[0];
    GnttabFreeGrant(Fdo, Context);
    IoFreeWorkItem(PendingIrp->Tail.Overlay.DriverContext[1]);

    PendingIrp->IoStatus.Status = STATUS_SUCCESS;
    PendingIrp->IoStatus.Information = 0;
    IoCompleteRequest(PendingIrp, IO_NO_INCREMENT);

    return STATUS_SUCCESS;

fail2:
    Error("Fail2\n");

fail1:
    Error("Fail1 (%08x)\n", Status);
    return Status;
}

DECLSPEC_NOINLINE
NTSTATUS
IoctlGnttabMapForeignPages(
    _In_    PXENIFACE_FDO                     Fdo,
    _In_    PVOID                             Buffer,
    _In_    ULONG                             InLen,
    _In_    ULONG                             OutLen,
    _Inout_ PIRP                              Irp
    )
{
    NTSTATUS                                  Status;
    PVOID                                     Captured = NULL;
    PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN     In1;
    PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN_V2  In2;
    PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT    Out = Irp->UserBuffer;
    PXENIFACE_GNTTAB_CONTEXT                  Context;
    PULONG                                    References;
    ULONG                                     Offset;
    ULONG                                     Count;
    PIO_STACK_LOCATION                        Stack = IoGetCurrentIrpStackLocation(Irp);
    BOOLEAN Legacy = Stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES;

    Offset = Legacy ? (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN, References) :
                      (ULONG)FIELD_OFFSET(XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN_V2, References);
    if (InLen < Offset + sizeof(ULONG) || OutLen != sizeof(*Out))
        return STATUS_INVALID_BUFFER_SIZE;

    if (InLen - Offset > GNTTAB_MAX_PAGES * sizeof(ULONG))
        return STATUS_INVALID_PARAMETER;

    Count = (InLen - Offset) / sizeof(ULONG);

    Status = __CaptureUserBuffer(Buffer, InLen, &Captured);
    if (!NT_SUCCESS(Status))
        return Status;

    Context = GnttabAllocateContext(Fdo);
    if (Context == NULL) {
        __FreeCapturedBuffer(Captured);
        return STATUS_NO_MEMORY;
    }

    Context->Type = XENIFACE_GNTTAB_CONTEXT_MAP;
    Context->FileObject = Stack->FileObject;
    Context->UseRequestId = Legacy;

    if (Legacy) {
        In1 = Captured;
        Context->RequestId = In1->RequestId;
        Context->RemoteDomain = In1->RemoteDomain;
        Context->NumberPages = In1->NumberPages;
        Context->Flags = In1->Flags;
        Context->NotifyOffset = In1->NotifyOffset;
        Context->NotifyPort = In1->NotifyPort;
        References = In1->References;
    } else {
        In2 = Captured;
        Context->RemoteDomain = In2->RemoteDomain;
        Context->NumberPages = In2->NumberPages;
        Context->Flags = In2->Flags;
        Context->NotifyOffset = In2->NotifyOffset;
        Context->NotifyPort = In2->NotifyPort;
        References = In2->References;
    }

    Status = STATUS_INVALID_PARAMETER;
    if (Context->NumberPages == 0 || Context->NumberPages > Count ||
        ((Context->Flags & XENIFACE_GNTTAB_USE_NOTIFY_OFFSET) &&
         (Context->NotifyOffset >= Context->NumberPages * PAGE_SIZE || (Context->Flags & XENIFACE_GNTTAB_READONLY))) ||
        (Legacy && FindGnttabIrp(Fdo, Context) != NULL))
        goto fail;

    if (Context->Flags & XENIFACE_GNTTAB_USE_NOTIFY_PORT)
        Context->Map.NotifyChannel = EvtchnReference(Fdo, Context->NotifyPort, NULL);

    // Allocate cancellation resources before queuing a pending request.
    Context->CancelWorkItem = IoAllocateWorkItem(Fdo->Dx->DeviceObject);
    Status = STATUS_NO_MEMORY;
    if (Context->CancelWorkItem == NULL)
        goto fail;

    Status = GnttabMapBatch(Fdo, Context, References);
    if (!NT_SUCCESS(Status))
        goto fail;

    Status = GnttabCreateUserView(Fdo, Context);
    if (!NT_SUCCESS(Status))
        goto fail;

#pragma prefast(suppress:6320)
    try {
        ProbeForWrite(Out, OutLen, 1);
        Out->Address = Context->UserVa;
    } except (EXCEPTION_EXECUTE_HANDLER) {
        Status = GetExceptionCode();
        goto fail;
    }

    Irp->Tail.Overlay.DriverContext[0] = Context;
    Irp->Tail.Overlay.DriverContext[1] = Context->CancelWorkItem;
    Status = IoCsqInsertIrpEx(&Fdo->IrpQueue, Irp, NULL, Context);
    if (!NT_SUCCESS(Status))
        goto fail;

    __FreeCapturedBuffer(Captured);
    return STATUS_PENDING;

fail:
    __FreeCapturedBuffer(Captured);
    GnttabReleaseMap(Fdo, Context); // Also retains partial mappings for retry.
    return Status;
}

_IRQL_requires_(PASSIVE_LEVEL)
DECLSPEC_NOINLINE
VOID
GnttabFreeMap(
    _In_ PXENIFACE_FDO                Fdo,
    _Inout_ PXENIFACE_GNTTAB_CONTEXT  Context
    )
{
    ASSERT(Context->Type == XENIFACE_GNTTAB_CONTEXT_MAP);
    Context->Map.NotifyOnCleanup = TRUE;
    GnttabReleaseMap(Fdo, Context);
}

DECLSPEC_NOINLINE
NTSTATUS
IoctlGnttabUnmapForeignPages(
    _In_ PXENIFACE_FDO          Fdo,
    _In_ PVOID                  Buffer,
    _In_ ULONG                  InLen,
    _In_ ULONG                  OutLen,
    _In_ ULONG                  ControlCode
    )
{
    NTSTATUS                    status;
    XENIFACE_GNTTAB_CONTEXT     SeekContext = {0};
    PXENIFACE_GNTTAB_CONTEXT    Context;
    PIRP                        PendingIrp;

    ASSERT(ControlCode == IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES
        || ControlCode == IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_V2);

    SeekContext.Type = XENIFACE_GNTTAB_CONTEXT_MAP;
    SeekContext.Process = PsGetCurrentProcess();

    if (ControlCode == IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES) {
        status = STATUS_INVALID_BUFFER_SIZE;
        if (InLen != sizeof(XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN) || OutLen != 0) {
            goto fail1;
        }

        PXENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN In = Buffer;
        SeekContext.UseRequestId = TRUE;
        SeekContext.RequestId = In->RequestId;

        Trace("> Process %p, Id %lu\n", SeekContext.Process, SeekContext.RequestId);
    } else {
        status = STATUS_INVALID_BUFFER_SIZE;
        if (InLen != sizeof(XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN_V2) || OutLen != 0) {
            goto fail1;
        }

        PXENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN_V2 In = Buffer;
        SeekContext.UseRequestId = FALSE;
        SeekContext.UserVa = In->Address;

        Trace("> Process %p, UserVa %p\n", SeekContext.Process, SeekContext.UserVa);
    }

    status = STATUS_NOT_FOUND;
    PendingIrp = IoCsqRemoveNextIrp(&Fdo->IrpQueue, &SeekContext);
    if (PendingIrp == NULL)
        goto fail2;

    Context = PendingIrp->Tail.Overlay.DriverContext[0];
    GnttabFreeMap(Fdo, Context);

    PendingIrp->IoStatus.Status = STATUS_SUCCESS;
    PendingIrp->IoStatus.Information = 0;
    IoCompleteRequest(PendingIrp, IO_NO_INCREMENT);

    return STATUS_SUCCESS;

fail2:
    Error("Fail2\n");

fail1:
    Error("Fail1 (%08x)\n", status);
    return status;
}
