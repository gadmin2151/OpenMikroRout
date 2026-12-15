import { html, t } from "./i18n.js";

/** Shared guards for long-lived editors and managed-interface deletion. */
export function assertDraftRevision(expected, current) {
  if (!Number.isSafeInteger(expected) || expected < 0 || expected !== current) {
    throw new Error(
      t(
        "Конфигурация изменилась в другой сессии. Введённые значения остаются в форме. Загрузите актуальный черновик и повторите изменение.",
      ),
    );
  }
  return expected;
}

function ruleGroups(config) {
  return [
    ["NAT", config.rules || []],
    ["Filter", config.filter_rules || []],
    ["Application rule", config.applications?.rules || []],
  ];
}

export function addressListUsers(config, name) {
  return ruleGroups(config).flatMap(([, rules]) =>
    rules.filter((rule) => rule.src_list === name || rule.dst_list === name),
  );
}

function interfaceSelections(config) {
  return [
    ["DNS Listen Interface", config.network?.dns?.listen_interfaces],
    ["Discovery settings", config.discovery?.interfaces],
    ["Scan settings", config.scanning?.interfaces],
    ["Applications", config.applications?.interfaces],
  ];
}

export function updateNameReferences(config, kind, oldName, newName) {
  if (!oldName || oldName === newName) return;
  const network = config.network;
  const rename = (rows, ...keys) => {
    for (const row of rows || [])
      for (const key of keys) if (row[key] === oldName) row[key] = newName;
  };
  if (kind === "pools") rename(network.dhcp_servers, "pool");
  if (kind === "dhcp_servers") rename(network.dhcp_reservations, "server");
  if (kind === "address_lists")
    rename(addressListUsers(config, oldName), "src_list", "dst_list");
  if (kind === "interface_lists")
    for (const [, rules] of ruleGroups(config))
      rename(rules, "in_interface_list", "out_interface_list");
  if (!["bridges", "vlans", "virtual_interfaces"].includes(kind)) return;
  for (const rows of [network.addresses, network.routes, network.dhcp_servers])
    rename(rows, "interface");
  rename(network.vlans, "parent");
  rename(config.fail2ban?.profiles, "in_interface");
  for (const tunnel of network.wireguard_interfaces || [])
    if (tunnel.server_access) rename([tunnel.server_access], "wan_interface");
  const replace = (names) => {
    for (const [index, name] of (names || []).entries())
      if (name === oldName) names[index] = newName;
  };
  for (const item of [
    ...(network.bridges || []),
    ...(network.interface_lists || []),
  ])
    replace(item.members);
  for (const [, names] of interfaceSelections(config)) replace(names);
  for (const [, rules] of ruleGroups(config))
    rename(rules, "in_interface", "out_interface");
}

export function linkReferences(config, name) {
  const network = config.network || {};
  const refs = [];
  const add = (label, item) => refs.push(`${t(label)}: ${item}`);
  for (const item of network.addresses || [])
    if (item.interface === name) add("IP Address", item.address);
  for (const item of network.routes || [])
    if (item.interface === name) add("Route", item.destination);
  for (const item of network.dhcp_servers || [])
    if (item.interface === name) add("DHCP Server", item.name);
  for (const item of network.wireguard_peers || [])
    if (item.interface === name) add("WireGuard Peer", item.name);
  for (const item of network.wireguard_interfaces || [])
    if (item.server_access?.wan_interface === name)
      add("WireGuard Server Access", item.name);
  for (const [label, names] of interfaceSelections(config))
    if (names?.includes(name)) add(label, name);
  for (const profile of config.fail2ban?.profiles || [])
    if (profile.in_interface === name) add("Fail2ban", profile.name);
  for (const item of network.vlans || [])
    if (item.parent === name) add("VLAN Parent", item.name);
  for (const item of network.bridges || [])
    if ((item.members || []).includes(name)) add("Bridge Port", item.name);
  for (const item of network.interface_lists || [])
    if ((item.members || []).includes(name)) add("Interface List", item.name);
  for (const [kind, rules] of ruleGroups(config)) {
    for (const item of rules)
      if (item.in_interface === name || item.out_interface === name)
        add(kind, item.name);
  }
  return refs;
}

export function assertLinkRemoval(config, kind, id) {
  if (
    ![
      "bridges",
      "vlans",
      "virtual_interfaces",
      "wireguard_interfaces",
    ].includes(kind)
  )
    return;
  const item = (config.network?.[kind] || []).find((item) => item.id === id);
  if (!item) return;
  const refs = linkReferences(config, item.name);
  if (refs.length) {
    const details =
      refs.slice(0, 8).join("; ") +
      (refs.length > 8 ? html`; ещё ${refs.length - 8}` : "");
    throw new Error(
      html`Нельзя удалить ${item.name}: ${details}. Сначала переназначьте или удалите эти зависимости.`,
    );
  }
}
