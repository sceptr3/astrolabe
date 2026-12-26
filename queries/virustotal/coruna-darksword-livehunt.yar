import "vt"

rule ios_exploit_kit_loader_links {
  meta:
    author = "VirusTotal (Joseliyo Sanchez)"
    description = "New URLs linking to loader scripts used to deliver Coruna and DarkSword iOS exploit kits"
    reference = "https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html"
    target_entity = "url"

  condition:
    vt.net.url.new_url and
    for any link in vt.net.url.outgoing_links : (
      link matches /\/assets\/rce_loader\.js\?site=/ or
      link matches /\/next-chain\/(boot|loader|config)\.js/ or
      link matches /\/js\/lp-router2\.js/
    )
}

rule ios_exploit_kit_console_or_globals {
  meta:
    author = "VirusTotal (Joseliyo Sanchez)"
    description = "New URLs whose browser console logs or JS globals expose Coruna / DarkSword delivery kits"
    reference = "https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html"
    target_entity = "url"

  condition:
    vt.net.url.new_url and (
      for any msg in vt.net.url.console_messages : (
        msg.content contains "chain_boot:" and msg.content contains "exfil="
      ) or
      for any name, value in vt.net.url.javascript_variables : (
        name == "__LAB_EXFIL_DOMAIN__"
      )
    )
}
