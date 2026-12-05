idf_component_register(SRCS "main.c" "wifi_prov.c" "portal_web.c" "admin_web.c" "rules_store.c" "stats_store.c" "dns_server.c"
                       INCLUDE_DIRS "."
                       EMBED_FILES "assets/admin.html" "assets/wifi_cfg.html")