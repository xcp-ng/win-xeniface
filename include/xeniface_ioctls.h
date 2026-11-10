/* Copyright (c) Xen Project.
 * Copyright (c) Cloud Software Group, Inc.
 * Copyright (c) Rafal Wojdyla <omeg@invisiblethingslab.com>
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

/*! \file xeniface_ioctls.h
    \brief User-mode IOCTL interfaces to the XENIFACE driver
*/

#ifndef _XENIFACE_IOCTLS_H_
#define _XENIFACE_IOCTLS_H_

#include <windef.h>

/*! \brief XENIFACE device GUID */
DEFINE_GUID(GUID_INTERFACE_XENIFACE, \
    0xb2cfb085, 0xaa5e, 0x47e1, 0x8b, 0xf7, 0x97, 0x93, 0xf3, 0x15, 0x45, 0x65);

/*! \brief Bitmask of XenStore key permissions */
typedef enum _XENIFACE_STORE_PERMISSION_MASK {
    XENIFACE_STORE_PERM_NONE  = 0, /*!< No access */
    XENIFACE_STORE_PERM_READ  = 1, /*!< Read access */
    XENIFACE_STORE_PERM_WRITE = 2, /*!< Write access */
} XENIFACE_STORE_PERMISSION_MASK;

/*! \brief XenStore key permissions entry for a single domain */
typedef struct _XENIFACE_STORE_PERMISSION {
    USHORT                         Domain; /*!< Target domain */
    XENIFACE_STORE_PERMISSION_MASK Mask;   /*!< Permissions for the domain */
} XENIFACE_STORE_PERMISSION, *PXENIFACE_STORE_PERMISSION;

/*! \brief Bitmask of all available XenStore permission values */
#define XENIFACE_STORE_ALLOWED_PERMISSIONS \
    (XENIFACE_STORE_PERM_NONE | XENIFACE_STORE_PERM_READ | XENIFACE_STORE_PERM_WRITE)

/*! \brief Read a value from XenStore

    Input: NUL-terminated CHAR array containing the requested key's path

    Output: NUL-terminated CHAR array containing the requested key's value
*/
#define IOCTL_XENIFACE_STORE_READ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Write a value to XenStore

    Input: NUL-terminated CHAR array containing the requested key's path,
           NUL-terminated CHAR array containing the key's value,
           final NUL terminator

    Output: None
*/
#define IOCTL_XENIFACE_STORE_WRITE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Enumerate all immediate child keys of a XenStore key

    Input: NUL-terminated CHAR array containing the requested key's path

    Output: List of NUL-terminated CHAR arrays containing the child key names,
            followed by a NUL CHAR
*/
#define IOCTL_XENIFACE_STORE_DIRECTORY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Remove a key from XenStore

    Input: NUL-terminated CHAR array containing the requested key's path

    Output: None
*/
#define IOCTL_XENIFACE_STORE_REMOVE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Set permissions for a XenStore key

    Input: XENIFACE_STORE_SET_PERMISSIONS_IN

    Output: None
*/
#define IOCTL_XENIFACE_STORE_SET_PERMISSIONS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_STORE_SET_PERMISSIONS */
typedef struct _XENIFACE_STORE_SET_PERMISSIONS_IN {
    PCHAR                     Path;                       /*!< NUL-terminated path to a XenStore key */
    ULONG                     PathLength;                 /*!< Size of Path in bytes, including the NUL terminator */
    ULONG                     NumberPermissions;          /*!< Number of permission entries */
    XENIFACE_STORE_PERMISSION Permissions[ANYSIZE_ARRAY]; /*!< Permission entries */
} XENIFACE_STORE_SET_PERMISSIONS_IN, *PXENIFACE_STORE_SET_PERMISSIONS_IN;

/*! \brief Add a XenStore watch

    Input: XENIFACE_STORE_ADD_WATCH_IN

    Output: XENIFACE_STORE_ADD_WATCH_OUT
*/
#define IOCTL_XENIFACE_STORE_ADD_WATCH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_STORE_ADD_WATCH */
typedef struct _XENIFACE_STORE_ADD_WATCH_IN {
    PCHAR  Path;       /*!< NUL-terminated path to a XenStore key */
    ULONG  PathLength; /*!< Size of Path in bytes, including the NUL terminator */
    HANDLE Event;      /*!< Handle to an event object that will be signaled when the watch fires */
} XENIFACE_STORE_ADD_WATCH_IN, *PXENIFACE_STORE_ADD_WATCH_IN;

/*! \brief Output for IOCTL_XENIFACE_STORE_ADD_WATCH */
typedef struct _XENIFACE_STORE_ADD_WATCH_OUT {
    PVOID Context; /*!< Handle to the watch */
} XENIFACE_STORE_ADD_WATCH_OUT, *PXENIFACE_STORE_ADD_WATCH_OUT;

/*! \brief Remove a XenStore watch

    Input: XENIFACE_STORE_REMOVE_WATCH_IN

    Output: None
*/
#define IOCTL_XENIFACE_STORE_REMOVE_WATCH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_STORE_REMOVE_WATCH */
typedef struct _XENIFACE_STORE_REMOVE_WATCH_IN {
    PVOID Context; /*!< Handle to the watch */
} XENIFACE_STORE_REMOVE_WATCH_IN, *PXENIFACE_STORE_REMOVE_WATCH_IN;

/*! \brief Open an event channel that was already bound by a remote domain

    Input: XENIFACE_EVTCHN_BIND_INTERDOMAIN_IN

    Output: XENIFACE_EVTCHN_BIND_INTERDOMAIN_OUT
*/
#define IOCTL_XENIFACE_EVTCHN_BIND_INTERDOMAIN \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_EVTCHN_BIND_INTERDOMAIN */
typedef struct _XENIFACE_EVTCHN_BIND_INTERDOMAIN_IN {
    USHORT  RemoteDomain; /*!< Remote domain that has already bound the channel */
    ULONG   RemotePort;   /*!< Port number that is assigned to the event channel in the RemoteDomain */
    BOOLEAN Mask;         /*!< Set to TRUE if the event channel should be initially masked */
    HANDLE  Event;        /*!< Handle to an event object that will receive event channel notifications */
} XENIFACE_EVTCHN_BIND_INTERDOMAIN_IN, *PXENIFACE_EVTCHN_BIND_INTERDOMAIN_IN;

/*! \brief Output for IOCTL_XENIFACE_EVTCHN_BIND_INTERDOMAIN */
typedef struct _XENIFACE_EVTCHN_BIND_INTERDOMAIN_OUT {
    ULONG LocalPort; /*!< Local port number that is assigned to the event channel */
} XENIFACE_EVTCHN_BIND_INTERDOMAIN_OUT, *PXENIFACE_EVTCHN_BIND_INTERDOMAIN_OUT;

/*! \brief Open an unbound event channel

    Input: XENIFACE_EVTCHN_BIND_UNBOUND_IN

    Output: XENIFACE_EVTCHN_BIND_UNBOUND_OUT
*/
#define IOCTL_XENIFACE_EVTCHN_BIND_UNBOUND \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_EVTCHN_BIND_UNBOUND */
typedef struct _XENIFACE_EVTCHN_BIND_UNBOUND_IN {
    USHORT  RemoteDomain; /*!< Remote domain that will bind the channel */
    BOOLEAN Mask;         /*!< Set to TRUE if the event channel should be initially masked */
    HANDLE  Event;        /*!< Handle to an event object that will receive event channel notifications */
} XENIFACE_EVTCHN_BIND_UNBOUND_IN, *PXENIFACE_EVTCHN_BIND_UNBOUND_IN;

/*! \brief Output for IOCTL_XENIFACE_EVTCHN_BIND_UNBOUND */
typedef struct _XENIFACE_EVTCHN_BIND_UNBOUND_OUT {
    ULONG LocalPort; /*!< Local port number that is assigned to the event channel */
} XENIFACE_EVTCHN_BIND_UNBOUND_OUT, *PXENIFACE_EVTCHN_BIND_UNBOUND_OUT;

/*! \brief Close an event channel

    Input: XENIFACE_EVTCHN_CLOSE_IN

    Output: None
*/
#define IOCTL_XENIFACE_EVTCHN_CLOSE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_EVTCHN_CLOSE */
typedef struct _XENIFACE_EVTCHN_CLOSE_IN {
    ULONG LocalPort; /*!< Local port number that is assigned to the event channel */
} XENIFACE_EVTCHN_CLOSE_IN, *PXENIFACE_EVTCHN_CLOSE_IN;

/*! \brief Notify the remote end of an event channel

    Input: XENIFACE_EVTCHN_CLOSE_IN

    Output: None
*/
#define IOCTL_XENIFACE_EVTCHN_NOTIFY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_EVTCHN_NOTIFY */
typedef struct _XENIFACE_EVTCHN_NOTIFY_IN {
    ULONG LocalPort; /*!< Local port number that is assigned to the event channel */
} XENIFACE_EVTCHN_NOTIFY_IN, *PXENIFACE_EVTCHN_NOTIFY_IN;

/*! \brief Unmask an event channel

    Input: XENIFACE_EVTCHN_CLOSE_IN

    Output: None
*/
#define IOCTL_XENIFACE_EVTCHN_UNMASK \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_EVTCHN_UNMASK */
typedef struct _XENIFACE_EVTCHN_UNMASK_IN {
    ULONG LocalPort; /*!< Local port number that is assigned to the event channel */
} XENIFACE_EVTCHN_UNMASK_IN, *PXENIFACE_EVTCHN_UNMASK_IN;

/*! \brief Bitmask of grant and foreign page mapping flags */
typedef enum _XENIFACE_GNTTAB_PAGE_FLAGS {
    XENIFACE_GNTTAB_READONLY          = 1 << 0, /*!< If set, the granted/mapped pages are read-only */
    XENIFACE_GNTTAB_USE_NOTIFY_OFFSET = 1 << 1, /*!< If set, the NotifyOffset member of the grant/map IOCTL input is used */
    XENIFACE_GNTTAB_USE_NOTIFY_PORT   = 1 << 2, /*!< If set, the NotifyPort member of the grant/map IOCTL input is used */
} XENIFACE_GNTTAB_PAGE_FLAGS;

/*! \brief Grant permission to access local memory pages to a foreign domain
    \deprecated Use the _V2 IOCTLs that don't need RequestId input instead
    \note This IOCTL must be asynchronous. The driver doesn't complete the request
          until the grant is explicitly revoked or the calling thread terminates.
          Granted memory is allocated by the driver.

    Input: XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN

    Output: XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT
*/
#define IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_NEITHER, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS */
typedef struct _XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN {
    ULONG                      RequestId;    /*!< A unique (for the calling process) number identifying the request */
    USHORT                     RemoteDomain; /*!< Remote domain that is being granted access */
    ULONG                      NumberPages;  /*!< Number of 4k pages to grant access to */
    XENIFACE_GNTTAB_PAGE_FLAGS Flags;        /*!< Additional flags */
    ULONG                      NotifyOffset; /*!< Offset of a byte in the granted region that will be set to 0 when the grant is revoked */
    ULONG                      NotifyPort;   /*!< Local port number of an open event channel that will be notified when the grant is revoked */
} XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN, *PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS */
typedef struct _XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT {
    PVOID Address;                   /*!< User-mode address of the granted memory region */
    ULONG References[ANYSIZE_ARRAY]; /*!< An array of Xen-assigned references for each granted page */
} XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT, *PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT;

/*! \brief Grant permission to access local memory pages to a foreign domain
    \note This IOCTL must be asynchronous. The driver doesn't complete the request
          until the grant is explicitly revoked or the calling thread terminates.
          Granted memory may be already mapped or allocated by the driver.

    Input: XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN_V2

    Output: XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT_V2
*/
#define IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_V2 \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_NEITHER, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_V2 */
typedef struct _XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN_V2 {
    USHORT                     RemoteDomain; /*!< Remote domain that is being granted access */
    PVOID                      Address;      /*!< Address of the granted memory region, allocated by the driver if NULL */
    ULONG                      NumberPages;  /*!< Number of 4k pages to grant access to */
    XENIFACE_GNTTAB_PAGE_FLAGS Flags;        /*!< Additional flags */
    ULONG                      NotifyOffset; /*!< Offset of a byte in the granted region that will be set to 0 when the grant is revoked */
    ULONG                      NotifyPort;   /*!< Local port number of an open event channel that will be notified when the grant is revoked */
} XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN_V2, *PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_IN_V2;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_V2 */
typedef struct _XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT \
    XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT_V2, *PXENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_OUT_V2;

/*! \brief Revoke a foreign domain access to a memory region
           previously granted by IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS
    \deprecated Use the _V2 IOCTLs that don't need RequestId input instead

    Input: XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN

    Output: None
*/
#define IOCTL_XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS */
typedef struct _XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN {
    ULONG RequestId; /*! Request ID used in the corresponding IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS call */
} XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN, *PXENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN;

/*! \brief Revoke a foreign domain access to a memory region
           previously granted by IOCTL_XENIFACE_GNTTAB_PERMIT_FOREIGN_ACCESS_V2

    Input: XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN_V2

    Output: None
*/
#define IOCTL_XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_V2 \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_V2 */
typedef struct _XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN_V2 {
    PVOID Address; /*!< User-mode address of the shared memory region */
} XENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN_V2, * PXENIFACE_GNTTAB_REVOKE_FOREIGN_ACCESS_IN_V2;

/*! \brief Map a foreign memory region into the current address space
    \deprecated Use the _V2 IOCTLs that don't need RequestId input instead
    \note This IOCTL must be asynchronous. The driver doesn't complete the request
          until the memory is explicitly unmapped or the calling thread terminates.

    Input: XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN

    Output: XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT
*/
#define IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_NEITHER, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES */
typedef struct _XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN {
    ULONG                      RequestId;                 /*!< A unique (for the calling process) number identifying the request */
    USHORT                     RemoteDomain;              /*!< Remote domain that has granted access to the pages */
    ULONG                      NumberPages;               /*!< Number of 4k pages to map */
    XENIFACE_GNTTAB_PAGE_FLAGS Flags;                     /*!< Additional flags */
    ULONG                      NotifyOffset;              /*!< Offset of a byte in the mapped region that will be set to 0 when the region is unmapped */
    ULONG                      NotifyPort;                /*!< Local port number of an open event channel that will be notified when the region is unmapped */
    ULONG                      References[ANYSIZE_ARRAY]; /*!< An array of Xen-assigned references for each granted page */
} XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN, *PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES */
typedef struct _XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT {
    PVOID Address; /*!< User-mode address of the shared memory region */
} XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT, *PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT;

/*! \brief Map a foreign memory region into the current address space
    \note This IOCTL must be asynchronous. The driver doesn't complete the request
          until the memory is explicitly unmapped or the calling thread terminates.

    Input: XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN_V2

    Output: XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT_V2
*/
#define IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_V2 \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x826, METHOD_NEITHER, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_V2 */
typedef struct _XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN_V2 {
    USHORT                     RemoteDomain;              /*!< Remote domain that has granted access to the pages */
    ULONG                      NumberPages;               /*!< Number of 4k pages to map */
    XENIFACE_GNTTAB_PAGE_FLAGS Flags;                     /*!< Additional flags */
    ULONG                      NotifyOffset;              /*!< Offset of a byte in the mapped region that will be set to 0 when the region is unmapped */
    ULONG                      NotifyPort;                /*!< Local port number of an open event channel that will be notified when the region is unmapped */
    ULONG                      References[ANYSIZE_ARRAY]; /*!< An array of Xen-assigned references for each granted page */
} XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN_V2, *PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_IN_V2;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_V2 */
typedef struct _XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT \
    XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT_V2, *PXENIFACE_GNTTAB_MAP_FOREIGN_PAGES_OUT_V2;

/*! \brief Unmap a foreign memory region mapped by IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES
           from the current address space
    \deprecated Use the _V2 IOCTLs that don't need RequestId input instead

    Input: XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN

    Output: None
*/
#define IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES */
typedef struct _XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN {
    ULONG RequestId; /*! Request ID used in the corresponding IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES call */
} XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN, *PXENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN;

/*! \brief Unmap a foreign memory region mapped by IOCTL_XENIFACE_GNTTAB_MAP_FOREIGN_PAGES_V2
           from the current address space

    Input: XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN_V2

    Output: None
*/
#define IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_V2 \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x827, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_V2 */
typedef struct _XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN_V2 {
    PVOID Address; /*!< User-mode address of the shared memory region */
} XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN_V2, *PXENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES_IN_V2;

/*! \brief Maximum number of pages in a single map request or batch */
#define XENIFACE_GNTTAB_BATCH_COUNT_MAX 256

/*! \brief Maximum number of pages in a mapping */
#define XENIFACE_GNTTAB_MAPPING_COUNT_MAX 0xFFFFF

/*! \brief Create an empty mapping for foreign pages

    Populate the mapping with IOCTL_XENIFACE_GNTTAB_MAP_BATCH, then obtain
    a user-mode view with IOCTL_XENIFACE_GNTTAB_CREATE_USER_VIEW. The remote
    domain, access flags and cleanup notifications are fixed for the lifetime
    of the mapping. A notify byte requires a writable mapping and is cleared
    before its view is removed. The event channel must belong to the same open
    handle and is retained until mapping release. Its notification is sent only
    after all pages are unmapped and the mapping is destroyed.

    The batched mapping IOCTLs use METHOD_BUFFERED and complete synchronously.
    Mapping IDs belong to the creating process and open file handle. Closing
    the handle releases its mappings, the driver retries failed cleanup.

    Input: XENIFACE_GNTTAB_CREATE_MAPPING_IN

    Output: XENIFACE_GNTTAB_MAPPING_ID
*/
#define IOCTL_XENIFACE_GNTTAB_CREATE_MAPPING \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x828, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Map a batch of foreign pages into an existing mapping

    Batches may be mapped in any order at the requested page offset. A batch
    overlapping any mapped page fails with STATUS_DEVICE_BUSY. Successful
    pages remain mapped after a partial failure. To retry failed pages, submit
    new batches covering only their unmapped slots.

    The IOCTL succeeds when its output is delivered, even if mapping failed.
    Status contains batch processing errors, Results contains per-page
    hypervisor errors.

    Input: XENIFACE_GNTTAB_MAP_BATCH_IN

    Output: XENIFACE_GNTTAB_BATCH_OUT
*/
#define IOCTL_XENIFACE_GNTTAB_MAP_BATCH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x829, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Create a user-mode view of a fully populated mapping

    Returns STATUS_DEVICE_NOT_READY if any page is unmapped. Repeated calls
    reuse the existing view. After a batch unmap removes the view, another view
    can be created only after all pages are mapped again.

    Stop all accesses to the view before unmapping, releasing the mapping,
    or closing its owning file handle.

    Input: XENIFACE_GNTTAB_MAPPING_ID

    Output: XENIFACE_GNTTAB_CREATE_USER_VIEW_OUT
*/
#define IOCTL_XENIFACE_GNTTAB_CREATE_USER_VIEW \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82A, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Unmap a batch of foreign pages from an existing mapping

    Stop all accesses to the user-mode view before calling. A valid unmap
    removes the entire view before attempting any grant unmaps, even if some
    pages fail to unmap. Empty slots succeed, so the entire batch can safely
    be retried after a partial failure. The mapping and ID remain valid.

    The IOCTL succeeds when its output is delivered, even if the batch failed.
    Status contains batch processing errors, Results contains per-page
    hypervisor errors.

    Input: XENIFACE_GNTTAB_UNMAP_BATCH_IN

    Output: XENIFACE_GNTTAB_BATCH_OUT
*/
#define IOCTL_XENIFACE_GNTTAB_UNMAP_BATCH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82B, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Destroy an empty mapping and invalidate its ID

    All pages must be unmapped. A successful call frees the mapping
    and sends any configured port notification.

    Input: XENIFACE_GNTTAB_MAPPING_ID

    Output: None
*/
#define IOCTL_XENIFACE_GNTTAB_DESTROY_MAPPING \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82C, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Create a mapping, map one batch, and obtain its user-mode view

    Completes synchronously and succeeds only when every page is mapped and
    the view is ready. A failure rolls back the entire request, the driver
    retains failed rollback cleanup for retry.

    The ID has the same process and file ownership as IDs returned by
    IOCTL_XENIFACE_GNTTAB_CREATE_MAPPING. Use IOCTL_XENIFACE_GNTTAB_UNMAP_PAGES
    to release the entire mapping.

    Input: XENIFACE_GNTTAB_MAP_PAGES_IN

    Output: XENIFACE_GNTTAB_MAP_PAGES_OUT
*/
#define IOCTL_XENIFACE_GNTTAB_MAP_PAGES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82E, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Unmap all foreign pages and destroy the mapping

    Stop all accesses to the user-mode view before calling. Removes the view
    and invalidates the ID before returning success. The driver takes ownership
    of failed unmaps or mapping destruction and retries them during cleanup.
    Accepts empty, partially populated and fully populated mappings of any size.
    Success acknowledges release; it does not guarantee that all foreign grant
    handles are already unmapped. A configured port notification follows actual
    destruction of this mapping only, not cleanup of other mappings.

    Input: XENIFACE_GNTTAB_MAPPING_ID

    Output: None
*/
#define IOCTL_XENIFACE_GNTTAB_UNMAP_PAGES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82F, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_CREATE_MAPPING */
typedef struct _XENIFACE_GNTTAB_CREATE_MAPPING_IN {
    ULONG NumberPages;  /*!< Number of pages, from 1 to XENIFACE_GNTTAB_MAPPING_COUNT_MAX */
    USHORT RemoteDomain; /*!< Remote domain granting access to the pages */
    USHORT Reserved;     /*!< Must be zero */
    ULONG Flags;         /*!< XENIFACE_GNTTAB_READONLY and XENIFACE_GNTTAB_USE_NOTIFY_* */
    ULONG NotifyOffset;  /*!< Byte to clear before removing the view, if enabled */
    ULONG NotifyPort;    /*!< Local event channel port to notify after release, if enabled */
} XENIFACE_GNTTAB_CREATE_MAPPING_IN;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_CREATE_MAPPING and input for
           IOCTL_XENIFACE_GNTTAB_CREATE_USER_VIEW,
           IOCTL_XENIFACE_GNTTAB_DESTROY_MAPPING, and IOCTL_XENIFACE_GNTTAB_UNMAP_PAGES
*/
typedef struct _XENIFACE_GNTTAB_MAPPING_ID {
    ULONGLONG Id; /*!< Opaque mapping ID; zero is invalid */
} XENIFACE_GNTTAB_MAPPING_ID;

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_MAP_PAGES

    Buffer size: FIELD_OFFSET(XENIFACE_GNTTAB_MAP_PAGES_IN, References[NumberPages]) bytes
*/
typedef struct _XENIFACE_GNTTAB_MAP_PAGES_IN {
    XENIFACE_GNTTAB_CREATE_MAPPING_IN Mapping; /*!< Creation parameters; at most XENIFACE_GNTTAB_BATCH_COUNT_MAX pages */
    ULONG References[ANYSIZE_ARRAY]; /*!< Xen grant references in page order */
} XENIFACE_GNTTAB_MAP_PAGES_IN;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_MAP_PAGES
*/
typedef struct _XENIFACE_GNTTAB_MAP_PAGES_OUT {
    ULONGLONG Id;      /*!< Opaque mapping ID; zero is invalid */
    ULONGLONG Address; /*!< User-mode address */
} XENIFACE_GNTTAB_MAP_PAGES_OUT;

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_MAP_BATCH
    Buffer size: FIELD_OFFSET(XENIFACE_GNTTAB_MAP_BATCH_IN, References[NumberPages]) bytes
*/
typedef struct _XENIFACE_GNTTAB_MAP_BATCH_IN {
    ULONGLONG Id;                    /*!< Mapping ID returned by a create or map request */
    ULONG Offset;                    /*!< Starting page index in the mapping */
    ULONG NumberPages;               /*!< Number of pages, from 1 to XENIFACE_GNTTAB_BATCH_COUNT_MAX */
    ULONG References[ANYSIZE_ARRAY]; /*!< Xen grant references in page order */
} XENIFACE_GNTTAB_MAP_BATCH_IN;

/*! \brief Input for IOCTL_XENIFACE_GNTTAB_UNMAP_BATCH */
typedef struct _XENIFACE_GNTTAB_UNMAP_BATCH_IN {
    ULONGLONG Id;      /*!< Mapping ID returned by a create or map request */
    ULONG Offset;      /*!< Starting page index in the mapping */
    ULONG NumberPages; /*!< Number of pages, from 1 to XENIFACE_GNTTAB_BATCH_COUNT_MAX */
} XENIFACE_GNTTAB_UNMAP_BATCH_IN;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_MAP_BATCH and IOCTL_XENIFACE_GNTTAB_UNMAP_BATCH

    Buffer size: FIELD_OFFSET(XENIFACE_GNTTAB_BATCH_OUT, Results[NumberPages]) bytes.
    Status and Results contain  NTSTATUS values.
*/
typedef struct _XENIFACE_GNTTAB_BATCH_OUT {
    LONG Status;                 /*!< Overall batch status, including batch processing errors */
    LONG Results[ANYSIZE_ARRAY]; /*!< Page-level hypercall results; STATUS_SUCCESS if no hypercall runs */
} XENIFACE_GNTTAB_BATCH_OUT;

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_CREATE_USER_VIEW */
typedef struct _XENIFACE_GNTTAB_CREATE_USER_VIEW_OUT {
    ULONGLONG Address; /*!< User-mode address */
} XENIFACE_GNTTAB_CREATE_USER_VIEW_OUT;

/*! \brief Gets the current suspend count.

    Input: None

    Output: ULONG
*/
#define IOCTL_XENIFACE_SUSPEND_GET_COUNT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Input for IOCTL_XENIFACE_SUSPEND_REGISTER */
typedef struct _XENIFACE_SUSPEND_REGISTER_IN {
    HANDLE Event; /*!< Handle to an event object that will receive suspend notifications */
} XENIFACE_SUSPEND_REGISTER_IN, *PXENIFACE_SUSPEND_REGISTER_IN;

/*! \brief Input for IOCTL_XENIFACE_SUSPEND_DEREGISTER */
typedef struct _XENIFACE_SUSPEND_REGISTER_OUT {
    PVOID Context; /*!< Handle to the suspend event */
} XENIFACE_SUSPEND_REGISTER_OUT, *PXENIFACE_SUSPEND_REGISTER_OUT;

/*! \brief Registers an event which is signalled on resume-from-suspend

    Input: XENIFACE_SUSPEND_REGISTER_IN

    Output: XENIFACE_SUSPEND_REGISTER_OUT
*/
#define IOCTL_XENIFACE_SUSPEND_REGISTER \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Deregisters an event which is signalled on resume-from-suspend

    Input: XENIFACE_SUSPEND_REGISTER_OUT

    Output: None
*/
#define IOCTL_XENIFACE_SUSPEND_DEREGISTER \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x832, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Gets the current time.

    Input: None

    Output: LARGE_INTEGER
*/
#define IOCTL_XENIFACE_SHAREDINFO_GET_TIME \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Output for IOCTL_XENIFACE_GNTTAB_UNMAP_FOREIGN_PAGES */
typedef struct _XENIFACE_SHAREDINFO_GET_TIME_OUT {
    FILETIME Time; /*!< Current wallclock time */
    BOOLEAN Local; /*!< TRUE is wallclock is in local time, FALSE if it is in UTC */
} XENIFACE_SHAREDINFO_GET_TIME_OUT, *PXENIFACE_SHAREDINFO_GET_TIME_OUT;

/*! \brief Logs a message to Dom0

    Input: NUL-terminated CHAR array containing the message to log
           Must be less than XENIFACE_LOG_MAX_LENGTH long, and only contain
           printable or newline characters ( isprint(x) || x == '\n' )

    Output: None
*/
#define IOCTL_XENIFACE_LOG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x84F, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*! \brief Maximum number of CHARs for IOCTL_XENIFACE_LOG, including NUL terminator
*/
#define XENIFACE_LOG_MAX_LENGTH         256

#endif // _XENIFACE_IOCTLS_H_
