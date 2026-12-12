
package xyz.flaron.auth;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public final class FlaronAuth extends JavaPlugin implements Listener {

    private final Map<String, Account> accounts = new ConcurrentHashMap<>();
    private final Map<String, BanState> bans = new ConcurrentHashMap<>();
    private final Map<UUID, Long> authenticated = new ConcurrentHashMap<>();
    private final Map<UUID, Integer> attempts = new ConcurrentHashMap<>();
    private final Map<UUID, Long> joinTimes = new ConcurrentHashMap<>();
    private final Map<UUID, Location> returnLocations = new ConcurrentHashMap<>();

    private File dataFile;
    private YamlConfiguration data;
    private BukkitTask ticker;

    private String key(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    @Override
    public void onEnable() {
        saveDefaultConfig();
        loadData();
        Bukkit.getPluginManager().registerEvents(this, this);

        ticker = Bukkit.getScheduler().runTaskTimer(
                this, this::tickUnauthenticated, 20L, 20L
        );

        getLogger().info("FlaronAuth enabled. Accounts: " + accounts.size());
    }

    @Override
    public void onDisable() {
        if (ticker != null) ticker.cancel();
        saveData();
    }

    private void loadData() {
        dataFile = new File(getDataFolder(), "players.yml");
        if (!dataFile.exists()) {
            getDataFolder().mkdirs();
            data = new YamlConfiguration();
            return;
        }

        data = YamlConfiguration.loadConfiguration(dataFile);

        ConfigurationSection root = data.getConfigurationSection("players");
        if (root != null) {
            for (String id : root.getKeys(false)) {
                String path = "players." + id;
                String name = data.getString(path + ".name", "");
                if (name.isBlank()) continue;

                Account account = new Account(
                        name,
                        data.getString(path + ".hash", ""),
                        data.getString(path + ".last-ip", ""),
                        data.getLong(path + ".last-auth", 0L)
                );

                accounts.put(key(name), account);
            }
        }

        ConfigurationSection banRoot = data.getConfigurationSection("ip-bans");
        if (banRoot != null) {
            for (String ip : banRoot.getKeys(false)) {
                bans.put(ip, new BanState(
                        banRoot.getLong(ip + ".until"),
                        banRoot.getLong(ip + ".last-ban"),
                        banRoot.getInt(ip + ".repeat")
                ));
            }
        }
    }

    private void saveData() {
        if (data == null) data = new YamlConfiguration();

        data.set("players", null);

        for (Account a : accounts.values()) {
            String path = "players." + key(a.name);
            data.set(path + ".name", a.name);
            data.set(path + ".hash", a.hash);
            data.set(path + ".last-ip", a.lastIp);
            data.set(path + ".last-auth", a.lastAuth);
        }

        data.set("ip-bans", null);

        for (Map.Entry<String, BanState> entry : bans.entrySet()) {
            String path = "ip-bans." + entry.getKey();
            BanState b = entry.getValue();
            data.set(path + ".until", b.until);
            data.set(path + ".last-ban", b.lastBan);
            data.set(path + ".repeat", b.repeat);
        }

        try {
            data.save(dataFile);
        } catch (IOException e) {
            getLogger().severe("Could not save players.yml: " + e.getMessage());
        }
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent event) {
        Player p = event.getPlayer();
        String ip = ip(p);
        String nameKey = key(p.getName());

        BanState ban = bans.get(ip);
        if (ban != null && ban.until > System.currentTimeMillis()) {
            p.kickPlayer(message("banned").replace(
                    "%seconds%",
                    String.valueOf((ban.until - System.currentTimeMillis()) / 1000)
            ));
            return;
        }

        if (isBedrock(p) && getConfig().getBoolean("settings.allow-bedrock-bypass", true)) {
            authenticated.put(p.getUniqueId(), System.currentTimeMillis());
            p.sendMessage(message("bedrock"));
            return;
        }

        Account account = accounts.get(nameKey);

        if (account != null && !account.name.equals(p.getName())) {
            p.kickPlayer(message("name-case").replace("%name%", account.name));
            return;
        }

        if (account != null
                && account.lastIp.equals(ip)
                && System.currentTimeMillis() - account.lastAuth
                <= getConfig().getLong("settings.remember-login-minutes", 5) * 60000L) {
            authenticated.put(p.getUniqueId(), System.currentTimeMillis());
            return;
        }

        joinTimes.put(p.getUniqueId(), System.currentTimeMillis());
        returnLocations.put(p.getUniqueId(), p.getLocation().clone());

        teleport(p, "auth");
        hideFromOthers(p);

        p.sendMessage(account == null ? message("register") : message("login"));
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        Player p = event.getPlayer();
        Account account = accounts.get(key(p.getName()));

        if (account != null && isAuthed(p)) {
            account.lastIp = ip(p);
            account.lastAuth = System.currentTimeMillis();
            saveData();
        }

        authenticated.remove(p.getUniqueId());
        attempts.remove(p.getUniqueId());
        joinTimes.remove(p.getUniqueId());
        returnLocations.remove(p.getUniqueId());
        showToOthers(p);
    }

    @EventHandler
    public void onMove(PlayerMoveEvent event) {
        if (isAuthed(event.getPlayer())) return;

        if (event.getTo() != null &&
                getConfig().getBoolean("settings.freeze-unauthenticated-players", true)) {

            if (event.getFrom().getBlockX() != event.getTo().getBlockX()
                    || event.getFrom().getBlockY() != event.getTo().getBlockY()
                    || event.getFrom().getBlockZ() != event.getTo().getBlockZ()) {
                event.setTo(event.getFrom());
            }
        }
    }

    @EventHandler
    public void onChat(AsyncPlayerChatEvent event) {
        if (!isAuthed(event.getPlayer())) event.setCancelled(true);
    }

    @EventHandler
    public void onInteract(PlayerInteractEvent event) {
        if (!isAuthed(event.getPlayer())) event.setCancelled(true);
    }

    @EventHandler
    public void onDrop(PlayerDropItemEvent event) {
        if (!isAuthed(event.getPlayer())) event.setCancelled(true);
    }

    @EventHandler
    public void onCommand(PlayerCommandPreprocessEvent event) {
        if (isAuthed(event.getPlayer())) return;

        String command = event.getMessage().toLowerCase(Locale.ROOT).split(" ")[0];

        if (!command.equals("/login") && !command.equals("/l")
                && !command.equals("/register") && !command.equals("/reg")) {
            event.setCancelled(true);
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command,
                             String label, String[] args) {

        String cmd = command.getName().toLowerCase(Locale.ROOT);

        if (cmd.equals("flaronauth")) {
            if (!sender.hasPermission("flaronauth.admin")) {
                sender.sendMessage("§cNo permission.");
                return true;
            }

            if (args.length > 0 && args[0].equalsIgnoreCase("reload")) {
                reloadConfig();
                sender.sendMessage("§aFlaronAuth reloaded.");
                return true;
            }
            return true;
        }

        if (!(sender instanceof Player p)) return true;

        String id = key(p.getName());
        Account account = accounts.get(id);

        if (cmd.equals("register")) {
            if (isAuthed(p)) return true;

            if (args.length != 2) {
                p.sendMessage("§c/register <password> <repeat password>");
                return true;
            }

            if (account != null) {
                p.sendMessage(message("already-registered"));
                return true;
            }

            if (args[0].length() <= getConfig().getInt("settings.min-password-length", 3)) {
                p.sendMessage(message("password-short"));
                return true;
            }

            if (!args[0].equals(args[1])) {
                p.sendMessage(message("password-mismatch"));
                return true;
            }

            if (countAccountsForIp(ip(p)) >= getConfig().getInt("settings.max-ip-registrations", 50)) {
                p.sendMessage(message("ip-limit"));
                return true;
            }

            accounts.put(id, new Account(p.getName(), hash(args[0]), ip(p), System.currentTimeMillis()));
            authenticated.put(p.getUniqueId(), System.currentTimeMillis());
            attempts.remove(p.getUniqueId());
            saveData();

            finishAuth(p, true);
            p.sendMessage(message("registered"));
            return true;
        }

        if (cmd.equals("login")) {
            if (isAuthed(p)) return true;

            if (account == null) {
                p.sendMessage(message("not-registered"));
                return true;
            }

            if (!account.name.equals(p.getName())) {
                p.sendMessage(message("name-case").replace("%name%", account.name));
                return true;
            }

            if (args.length != 1) {
                p.sendMessage("§c/login <password>");
                return true;
            }

            if (!verify(args[0], account.hash)) {
                int count = attempts.merge(p.getUniqueId(), 1, Integer::sum);

                p.sendMessage(message("wrong-password").replace(
                        "%remaining%", String.valueOf(Math.max(0, 3 - count))
                ));

                if (count >= getConfig().getInt("settings.attempts-before-ip-ban", 6)) {
                    banIp(ip(p));
                }
                return true;
            }

            account.lastIp = ip(p);
            account.lastAuth = System.currentTimeMillis();
            authenticated.put(p.getUniqueId(), System.currentTimeMillis());
            attempts.remove(p.getUniqueId());
            saveData();

            finishAuth(p, false);
            p.sendMessage(message("logged-in"));
            return true;
        }

        if (cmd.equals("password")) {
            if (!isAuthed(p)) return true;

            if (args.length != 3 || !args[0].equalsIgnoreCase("changed")) {
                p.sendMessage("§c/password changed <old password> <new password>");
                return true;
            }

            if (account == null || !verify(args[1], account.hash)) {
                p.sendMessage(message("wrong-password"));
                return true;
            }

            if (args[2].length() <= getConfig().getInt("settings.min-password-length", 3)) {
                p.sendMessage(message("password-short"));
                return true;
            }

            account.hash = hash(args[2]);
            saveData();
            p.sendMessage(message("password-changed"));
            return true;
        }

        return false;
    }

    private void finishAuth(Player p, boolean fresh) {
        joinTimes.remove(p.getUniqueId());
        showToOthers(p);

        if (fresh) {
            teleport(p, "new-player-spawn");
        } else {
            Location back = returnLocations.remove(p.getUniqueId());
            if (back != null && back.getWorld() != null) p.teleport(back);
        }
    }

    private void tickUnauthenticated() {
        long now = System.currentTimeMillis();

        for (Player p : Bukkit.getOnlinePlayers()) {
            if (isAuthed(p) || isBedrock(p)) continue;

            Long start = joinTimes.get(p.getUniqueId());
            if (start != null && now - start >=
                    getConfig().getLong("settings.login-timeout-seconds", 60) * 1000L) {
                p.kickPlayer(message("timeout"));
            }
        }
    }

    private boolean isAuthed(Player p) {
        return authenticated.containsKey(p.getUniqueId());
    }

    private void teleport(Player p, String key) {
        String path = "locations." + key;
        World world = Bukkit.getWorld(getConfig().getString(path + ".world", "world"));
        if (world == null) return;

        Location location = new Location(
                world,
                getConfig().getDouble(path + ".x"),
                getConfig().getDouble(path + ".y"),
                getConfig().getDouble(path + ".z"),
                (float) getConfig().getDouble(path + ".yaw"),
                (float) getConfig().getDouble(path + ".pitch")
        );

        p.teleport(location);
    }

    private void hideFromOthers(Player p) {
        if (!getConfig().getBoolean("settings.hide-unauthenticated-players", true)) return;

        for (Player other : Bukkit.getOnlinePlayers()) {
            if (!other.equals(p)) other.hidePlayer(this, p);
        }
    }

    private void showToOthers(Player p) {
        for (Player other : Bukkit.getOnlinePlayers()) {
            if (!other.equals(p)) other.showPlayer(this, p);
        }
    }

    private boolean isBedrock(Player p) {
        try {
            Class<?> api = Class.forName("org.geysermc.floodgate.api.FloodgateApi");
            Object instance = api.getMethod("getInstance").invoke(null);
            return (boolean) api.getMethod("isFloodgatePlayer", UUID.class)
                    .invoke(instance, p.getUniqueId());
        } catch (Throwable ignored) {
            return false;
        }
    }

    private String ip(Player p) {
        return p.getAddress() == null ? "unknown"
                : p.getAddress().getAddress().getHostAddress();
    }

    private String message(String key) {
        return ChatColor.translateAlternateColorCodes('&',
                getConfig().getString("messages." + key, "&c" + key));
    }

    private int countAccountsForIp(String ip) {
        int count = 0;
        for (Account a : accounts.values()) {
            if (ip.equals(a.lastIp)) count++;
        }
        return count;
    }

    private void banIp(String ip) {
        long now = System.currentTimeMillis();
        BanState b = bans.getOrDefault(ip, new BanState(0, 0, 0));

        boolean repeat = b.lastBan > 0 &&
                now - b.lastBan <= getConfig().getLong("settings.repeat-ban-window-minutes", 30) * 60000L;

        b.repeat = repeat ? b.repeat + 1 : 0;
        b.lastBan = now;

        int minutes = b.repeat > 0
                ? getConfig().getInt("settings.repeat-ban-minutes", 30)
                : getConfig().getInt("settings.first-ban-minutes", 5);

        b.until = now + minutes * 60000L;
        bans.put(ip, b);
        saveData();

        for (Player online : Bukkit.getOnlinePlayers()) {
            if (ip.equals(ip(online))) {
                online.kickPlayer(message("banned").replace("%seconds%", String.valueOf(minutes * 60)));
            }
        }
    }

    private String hash(String password) {
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);

            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210000, 256);
            byte[] result = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            spec.clearPassword();

            return "$pbkdf2$210000$" +
                    Base64.getEncoder().encodeToString(salt) + "$" +
                    Base64.getEncoder().encodeToString(result);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private boolean verify(String password, String encoded) {
        try {
            String[] parts = encoded.split("\\$");
            if (parts.length != 5 || !parts[1].equals("pbkdf2")) return false;

            int rounds = Integer.parseInt(parts[2]);
            byte[] salt = Base64.getDecoder().decode(parts[3]);
            byte[] expected = Base64.getDecoder().decode(parts[4]);

            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, rounds, expected.length * 8);
            byte[] actual = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            spec.clearPassword();

            return MessageDigest.isEqual(expected, actual);
        } catch (Exception e) {
            return false;
        }
    }

    private static final class Account {
        String name, hash, lastIp;
        long lastAuth;

        Account(String name, String hash, String ip, long auth) {
            this.name = name;
            this.hash = hash;
            this.lastIp = ip;
            this.lastAuth = auth;
        }
    }

    private static final class BanState {
        long until, lastBan;
        int repeat;

        BanState(long until, long lastBan, int repeat) {
            this.until = until;
            this.lastBan = lastBan;
            this.repeat = repeat;
        }
    }
                }
                                                                  
