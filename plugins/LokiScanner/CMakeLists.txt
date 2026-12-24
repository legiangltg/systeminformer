#
# Copyright (c) 2022 Winsider Seminars & Solutions, Inc.  All rights reserved.
#
# This file is part of System Informer.
#

set(HEADERS
    "lokiscanner.h"
    "resource.h"
)
source_group("Header Files" FILES ${HEADERS})

set(RESOURCES
    "version.rc"
    "LokiScanner.rc"
    "loki.ico"
)
source_group("Resource Files" FILES ${RESOURCES})

set(SOURCES
    "anomaly.c"
    "defense.c"
    "dialog.c"
    "main.c"
    "mitigation.c"
    "netintel.c"
    "options.c"
    "persistence.c"
    "scanner.c"
    "sysmon.c"
    "timeline.c"
)
source_group("Source Files" FILES ${SOURCES})

set(ALL_FILES
    ${HEADERS}
    ${RESOURCES}
    ${SOURCES}
)

si_add_plugin(LokiScanner ${ALL_FILES})

target_link_libraries(LokiScanner PRIVATE
    user32
    gdi32
    ole32
    oleaut32
    wbemuuid
    taskschd
    shlwapi
    shell32
    ws2_32
)
