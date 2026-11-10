#ifndef _XENCONTROL_H_
#define _XENCONTROL_H_

#include <windows.h>
#include <varargs.h>
#include "xeniface_ioctls.h"

#ifdef XENCONTROL_EXPORTS
#    define XENCONTROL_API __declspec(dllexport)
#else
#    define XENCONTROL_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*! \typedef PXENCONTROL_CONTEXT
    \brief Library handle representing a Xen Interface session
*/
struct _XENCONTROL_CONTEXT;
typedef struct _XENCONTROL_CONTEXT *PXENCONTROL_CONTEXT;

/*! \typedef XENCONTROL_LOG_LEVEL
    \brief Log levels used by the library
*/
typedef enum
_XENCONTROL_LOG_LEVEL {
    XLL_ERROR = 1,
    XLL_WARNING,
    XLL_INFO,
    XLL_DEBUG,
    XLL_TRACE,
} XENCONTROL_LOG_LEVEL;

/*! \typedef XENCONTROL_LOGGER
    \brief Callback for receiving diagnostic messages from the library
*/
typedef void
XENCONTROL_LOGGER(
    _In_ XENCONTROL_LOG_LEVEL   LogLevel,
    _In_ PCSTR                  Function,
    _In_ PCWSTR                 Message,
    _In_ va_list                Args
    );

/*! \brief Register a callback for receiving library's diagnostic messages
    \param Xc Xencontrol handle returned by XcOpen()
    \param Logger Callback to register
*/
XENCONTROL_API
void
XcRegisterLogger(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ XENCONTROL_LOGGER      *Logger
    );

/*! \brief Set log level threshold for library's diagnostic messages
    \param Xc Xencontrol handle returned by XcOpen()
    \param LogLevel Only messages with this level and above will be sent to the logger callback
*/
XENCONTROL_API
void
XcSetLogLevel(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ XENCONTROL_LOG_LEVEL   LogLevel
    );

/*! \brief Open the Xen Interface device
    \param Logger Callback for receiving library's diagnostic messages
    \param Xc Xencontrol handle representing a Xen Interface session
    \return Error code
*/
XENCONTROL_API
DWORD
XcOpen(
    _In_ XENCONTROL_LOGGER                          *Logger,
    _Outptr_result_maybenull_ PXENCONTROL_CONTEXT   *Xc
    );

/*! \brief Close the Xen Interface device
    \param Xc Xencontrol handle returned by XcOpen()
*/
XENCONTROL_API
void
XcClose(
    _In_ PXENCONTROL_CONTEXT    Xc
    );

/*! \brief Open an unbound event channel
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that will bind the channel
    \param Event Handle to an event object that will receive event channel notifications
    \param Mask Set to TRUE if the event channel should be initially masked
    \param LocalPort Port number that is assigned to the event channel
    \return Error code
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcEvtchnOpenUnbound(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ USHORT                 RemoteDomain,
    _In_ HANDLE                 Event,
    _In_ BOOL                   Mask,
    _Out_ ULONG                 *LocalPort
    );

/*! \brief Open an event channel that was already bound by a remote domain
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that has already bound the channel
    \param RemotePort Port number that is assigned to the event channel in the \a RemoteDomain
    \param Event Handle to an event that will receive event channel notifications
    \param Mask Set to TRUE if the event object channel should be initially masked
    \param LocalPort Port number that is assigned to the event channel
    \return Error code
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcEvtchnBindInterdomain(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ USHORT                 RemoteDomain,
    _In_ ULONG                  RemotePort,
    _In_ HANDLE                 Event,
    _In_ BOOL                   Mask,
    _Out_ ULONG                 *LocalPort
    );

/*! \brief Close an event channel
    \param Xc Xencontrol handle returned by XcOpen()
    \param LocalPort Port number that is assigned to the event channel
    \return Error code
*/
XENCONTROL_API
DWORD
XcEvtchnClose(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ ULONG                  LocalPort
    );

/*! \brief Notify the remote end of an event channel
    \param Xc Xencontrol handle returned by XcOpen()
    \param LocalPort Port number that is assigned to the event channel
    \return Error code
*/
XENCONTROL_API
DWORD
XcEvtchnNotify(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ ULONG                  LocalPort
    );

/*! \brief Unmask an event channel
    \param Xc Xencontrol handle returned by XcOpen()
    \param LocalPort Port number that is assigned to the event channel
    \return Error code
*/
XENCONTROL_API
DWORD
XcEvtchnUnmask(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ ULONG                  LocalPort
    );

/*! \brief Grant a \a RemoteDomain permission to access local newly allocated memory pages
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that is being granted access
    \param NumberPages Number of 4k pages to grant access to
    \param NotifyOffset Offset of a byte in the granted region that will be set to 0 when the grant is revoked
    \param NotifyPort Local port number of an open event channel that will be notified when the grant is revoked
    \param Flags Grant options
    \param Address Local user mode address of the granted memory region
    \param References An array of Xen grant numbers for every granted page
    \return Error code
*/
XENCONTROL_API
DWORD
XcGnttabPermitForeignAccess(
    _In_ PXENCONTROL_CONTEXT        Xc,
    _In_ USHORT                     RemoteDomain,
    _In_ ULONG                      NumberPages,
    _In_ ULONG                      NotifyOffset,
    _In_ ULONG                      NotifyPort,
    _In_ XENIFACE_GNTTAB_PAGE_FLAGS Flags,
    _Outptr_ PVOID                  *Address,
    _Out_ ULONG                     *References
    );

/*! \brief Grant a \a RemoteDomain permission to access local memory pages
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that is being granted access
    \param Address Address of the granted memory region, allocated by the driver if NULL
    \param NumberPages Number of 4k pages to grant access to
    \param NotifyOffset Offset of a byte in the granted region that will be set to 0 when the grant is revoked
    \param NotifyPort Local port number of an open event channel that will be notified when the grant is revoked
    \param Flags Grant options
    \param SharedAddress Local user mode address of the granted memory region
    \param References An array of Xen grant numbers for every granted page
    \return Error code
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabPermitForeignAccess2(
    _In_ PXENCONTROL_CONTEXT        Xc,
    _In_ USHORT                     RemoteDomain,
    _In_opt_ PVOID                  Address,
    _In_ ULONG                      NumberPages,
    _In_ ULONG                      NotifyOffset,
    _In_ ULONG                      NotifyPort,
    _In_ XENIFACE_GNTTAB_PAGE_FLAGS Flags,
    _Outptr_ PVOID                  *SharedAddress,
    _Out_ ULONG                     *References
);

/*! \brief Revoke a foreign domain access to previously granted memory region
    \param Xc Xencontrol handle returned by XcOpen()
    \param Address Local user mode address of the granted memory region
    \return Error code
*/
XENCONTROL_API
DWORD
XcGnttabRevokeForeignAccess(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PVOID                  Address
    );

/*! \brief Map a foreign memory region into the current address space
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that has granted access to the pages
    \param NumberPages Number of 4k pages to map
    \param References An array of Xen grant numbers for every granted page
    \param NotifyOffset Offset of a byte in the mapped region that will be set to 0 when the region is unmapped
    \param NotifyPort Local port number of an open event channel that will be notified when the region is unmapped
    \param Flags Map options
    \param Address Local user mode address of the mapped memory region
    \return Error code
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabMapForeignPages(
    _In_ PXENCONTROL_CONTEXT        Xc,
    _In_ USHORT                     RemoteDomain,
    _In_ ULONG                      NumberPages,
    _In_ PULONG                     References,
    _In_ ULONG                      NotifyOffset,
    _In_ ULONG                      NotifyPort,
    _In_ XENIFACE_GNTTAB_PAGE_FLAGS Flags,
    _Outptr_ PVOID                  *Address
    );

/*! \brief Unmap a foreign memory region from the current address space
    \param Xc Xencontrol handle returned by XcOpen()
    \param Address Local user mode address of the mapped memory region
    \return Error code
*/
XENCONTROL_API
DWORD
XcGnttabUnmapForeignPages(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PVOID                  Address
    );

/*! \brief Create an empty mapping for foreign memory pages
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that has granted access to the pages
    \param NumberPages Number of 4k pages in the mapping, from 1 to XENIFACE_GNTTAB_MAPPING_COUNT_MAX
    \param NotifyOffset Offset of a byte in the mapped region that will be set to 0 when the view is removed, if enabled
    \param NotifyPort Local port number of an open event channel that will be notified after mapping destruction, if enabled
    \param Flags Map and notification options
    \param Id Opaque mapping ID
    \return Win32 error code

    The batched mapping functions complete synchronously. Mapping IDs are scoped
    to \a Xc and its creating process. Populate the mapping with XcGnttabMapBatch(),
    then obtain a user-mode view with XcGnttabCreateUserView(). The caller must
    stop all memory accesses before releasing the entire mapping with
    XcGnttabUnmapPages(). Closing \a Xc also releases every remaining mapping
    through the driver's cleanup/retry path.

    The notification byte is cleared when a view is removed, and the retained
    event channel is notified after the mapping is destroyed.
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabCreateMapping(
    _In_ PXENCONTROL_CONTEXT        Xc,
    _In_ USHORT                     RemoteDomain,
    _In_ ULONG                      NumberPages,
    _In_ ULONG                      NotifyOffset,
    _In_ ULONG                      NotifyPort,
    _In_ XENIFACE_GNTTAB_PAGE_FLAGS Flags,
    _Out_ ULONGLONG                 *Id
    );

/*! \brief Map a batch of foreign pages into an existing mapping
    \param Xc Xencontrol handle returned by XcOpen()
    \param Id Mapping ID returned by XcGnttabCreateMapping() or XcGnttabMapPages()
    \param Offset Starting page index in the mapping
    \param NumberPages Number of 4k pages to map, from 1 to XENIFACE_GNTTAB_BATCH_COUNT_MAX
    \param References An array of Xen grant numbers for every page in the batch
    \param BatchStatus NTSTATUS value for batch processing
    \param Results An array of page-level hypercall NTSTATUS values for every page in the batch
    \return Win32 error code

    On ERROR_SUCCESS, \a BatchStatus and \a Results contain NTSTATUS values,
    including partial failures. Map only failed slots when retrying a map.
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabMapBatch(
    _In_ PXENCONTROL_CONTEXT             Xc,
    _In_ ULONGLONG                       Id,
    _In_ ULONG                           Offset,
    _In_ ULONG                           NumberPages,
    _In_reads_(NumberPages) const ULONG  *References,
    _Out_ LONG                           *BatchStatus,
    _Out_writes_(NumberPages) LONG       *Results
    );

/*! \brief Create a user-mode view of a fully populated mapping
    \param Xc Xencontrol handle returned by XcOpen()
    \param Id Mapping ID returned by XcGnttabCreateMapping() or XcGnttabMapPages()
    \param Address Local user mode address of the mapped memory region
    \return Win32 error code

    Every page must be mapped before creating a view. Repeated calls return the
    existing view. A batch unmap removes the view; it can be recreated after
    every page has been mapped again. Stop all accesses before unmap or release.
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabCreateUserView(
    _In_ PXENCONTROL_CONTEXT Xc,
    _In_ ULONGLONG           Id,
    _Outptr_ PVOID           *Address
    );

/*! \brief Unmap a batch of foreign pages from an existing mapping
    \param Xc Xencontrol handle returned by XcOpen()
    \param Id Mapping ID returned by XcGnttabCreateMapping() or XcGnttabMapPages()
    \param Offset Starting page index in the mapping
    \param NumberPages Number of 4k pages to unmap, from 1 to XENIFACE_GNTTAB_BATCH_COUNT_MAX
    \param BatchStatus NTSTATUS value for batch processing
    \param Results An array of page-level hypercall NTSTATUS values for every page in the batch
    \return Win32 error code

    Make one attempt to unmap \a NumberPages slots starting at the page \a Offset.
    Stop all memory accesses first. Every valid unmap removes the whole user view
    before attempting to unmap pages, including when the batch later fails.
    \a BatchStatus and \a Results contain NTSTATUS values only on ERROR_SUCCESS.
    Empty slots succeed, so callers may retry the original range after a partial
    failure. Failed pages remain mapped and the caller owns retry policy.

    This call does not destroy the mapping. Use XcGnttabDestroyMapping() after all
    pages are unmapped, or XcGnttabUnmapPages() or XcClose() to hand remaining
    cleanup and retries to the driver.
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabUnmapBatch(
    _In_ PXENCONTROL_CONTEXT        Xc,
    _In_ ULONGLONG                  Id,
    _In_ ULONG                      Offset,
    _In_ ULONG                      NumberPages,
    _Out_ LONG                      *BatchStatus,
    _Out_writes_(NumberPages) LONG  *Results
    );

/*! \brief Destroy an empty mapping and invalidate its ID
    \param Xc Xencontrol handle returned by XcOpen()
    \param Id Mapping ID returned by XcGnttabCreateMapping() or XcGnttabMapPages()
    \return Win32 error code

    All pages must be unmapped. A successful call frees the mapping and sends
    any configured event channel notification.
*/
XENCONTROL_API
DWORD
XcGnttabDestroyMapping(
    _In_ PXENCONTROL_CONTEXT Xc,
    _In_ ULONGLONG           Id
    );

/*! \brief Create a mapping, map one batch, and obtain its user-mode view
    \param Xc Xencontrol handle returned by XcOpen()
    \param RemoteDomain ID of a remote domain that has granted access to the pages
    \param NumberPages Number of 4k pages to map, from 1 to XENIFACE_GNTTAB_BATCH_COUNT_MAX
    \param References An array of Xen grant numbers for every mapped page
    \param NotifyOffset Offset of a byte in the mapped region that will be set to 0 when the view is removed, if enabled
    \param NotifyPort Local port number of an open event channel that will be notified after mapping destruction, if enabled
    \param Flags Map and notification options
    \param Id Opaque mapping ID
    \param Address Local user mode address of the mapped memory region
    \return Win32 error code

    Returns ERROR_SUCCESS only after every page and the user view are ready.
    On failure, \a Id is zero and \a Address is NULL. The driver owns rollback,
    including deferred cleanup if unmapping partially successful pages fails.
    Use XcGnttabCreateMapping(), XcGnttabMapBatch() and XcGnttabCreateUserView()
    to inspect page results or drive map retries. Notifications are enabled only
    after mapping and view creation succeed.
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcGnttabMapPages(
    _In_ PXENCONTROL_CONTEXT            Xc,
    _In_ USHORT                         RemoteDomain,
    _In_ ULONG                          NumberPages,
    _In_reads_(NumberPages) const ULONG *References,
    _In_ ULONG                          NotifyOffset,
    _In_ ULONG                          NotifyPort,
    _In_ XENIFACE_GNTTAB_PAGE_FLAGS     Flags,
    _Out_ ULONGLONG                     *Id,
    _Outptr_ PVOID                      *Address
    );

/*! \brief Unmap all foreign pages and destroy the mapping
    \param Xc Xencontrol handle returned by XcOpen()
    \param Id Mapping ID returned by XcGnttabCreateMapping() or XcGnttabMapPages()
    \return Win32 error code

    Stop all memory accesses before calling. On ERROR_SUCCESS the address and ID
    are invalid, and the driver owns any remaining grant cleanup/retries.
    Accepts empty, partially populated and fully populated mappings of any size.
    Success acknowledges release, not completion of all Xen grant unmaps.
    The configured port notification follows actual destruction of this mapping;
    it does not wait for cleanup of other mappings.
*/
XENCONTROL_API
DWORD
XcGnttabUnmapPages(
    _In_ PXENCONTROL_CONTEXT Xc,
    _In_ ULONGLONG           Id
    );

/*! \brief Read a XenStore key
    \param Xc Xencontrol handle returned by XcOpen()
    \param Path Path to the key
    \param cbValue Size of the \a Value buffer, in bytes
    \param Value Buffer that receives the value
    \return Error code
*/
XENCONTROL_API
DWORD
XcStoreRead(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PSTR                   Path,
    _In_ DWORD                  cbValue,
    _Out_ PSTR                  Value
    );

/*! \brief Write a value to a XenStore key
    \param Xc Xencontrol handle returned by XcOpen()
    \param Path Path to the key
    \param Value Value to write
    \return Error code
*/
XENCONTROL_API
DWORD
XcStoreWrite(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PSTR                   Path,
    _In_ PSTR                   Value
    );

/*! \brief Enumerate all immediate child keys of a XenStore key
    \param Xc Xencontrol handle returned by XcOpen()
    \param Path Path to the key
    \param cbOutput Size of the \a Output buffer, in bytes
    \param Output Buffer that receives a NUL-separated child key names
    \return Error code
*/
XENCONTROL_API
DWORD
XcStoreDirectory(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PSTR                   Path,
    _In_ DWORD                  cbOutput,
    _Out_ PSTR                  Output
    );

/*! \brief Remove a XenStore key
    \param Xc Xencontrol handle returned by XcOpen()
    \param Path Path to the key
    \return Error code
*/
XENCONTROL_API
DWORD
XcStoreRemove(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PSTR                   Path
    );

/*! \brief Set permissions of a XenStore key
    \param Xc Xencontrol handle returned by XcOpen()
    \param Path Path to the key
    \param Count Number of permissions
    \param Permissions Array of permissions to set
    \return Error code
*/
XENCONTROL_API
DWORD
XcStoreSetPermissions(
    _In_ PXENCONTROL_CONTEXT        Xc,
    _In_ PSTR                       Path,
    _In_ ULONG                      Count,
    _In_ PXENIFACE_STORE_PERMISSION Permissions
    );

/*! \brief Add a XenStore key watch
    \param Xc Xencontrol handle returned by XcOpen()
    \param Path Path to the key to be watched
    \param Event Handle to an event that will be signaled when the watch fires
    \param Handle An opaque value representing the watch
    \return Error code
*/
XENCONTROL_API
_Success_(return == ERROR_SUCCESS)
DWORD
XcStoreAddWatch(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PSTR                   Path,
    _In_ HANDLE                 Event,
    _Outptr_ PVOID              *Handle
    );

/*! \brief Remove a XenStore watch
    \param Xc Xencontrol handle returned by XcOpen()
    \param Handle Watch handle returned by XcStoreAddWatch()
    \return Error code
*/
XENCONTROL_API
DWORD
XcStoreRemoveWatch(
    _In_ PXENCONTROL_CONTEXT    Xc,
    _In_ PVOID                  Handle
    );

#ifdef __cplusplus
}
#endif

#endif // _XENCONTROL_H_
