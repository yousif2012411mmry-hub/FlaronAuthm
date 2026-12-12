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
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public final class FlaronAuth extends JavaPlugin implements Listener {
    private final Map<UUID, Account> accounts = new HashMap<>();
    private final Map<UUID, Integer> attempts = new ConcurrentHashMap<>();
    private final Map<String, BanState> bans = new HashMap<>();
    private final Map<UUID, Long> authenticated = new ConcurrentHashMap<>();
    private final Map<UUID, Location> returnLocations = new HashMap<>();
    private File dataFile;
    private YamlConfiguration data;
    private BukkitTask ticker;

    @Override public void onEnable() {
        saveDefaultConfig();
        loadData();
        Bukkit.getPluginManager().registerEvents(this, this);
        ticker = Bukkit.getScheduler().runTaskTimer(this, this::tickUnauthenticated, 20L, 20L);
        getLogger().info("FlaronAuth enabled. Existing accounts: " + accounts.size());
    }

    @Override public void onDisable() {
        if (ticker != null) ticker.cancel();
        saveData();
    }

    private void loadData() {
        dataFile = new File(getDataFolder(), "players.yml");
        if (!dataFile.exists()) { getDataFolder().mkdirs(); data = new YamlConfiguration(); return; }
        data = YamlConfiguration.loadConfiguration(dataFile);
        ConfigurationSection root = data.getConfigurationSection("players");
        if (root == null) return;
        for (String key : root.getKeys(false)) {
            try {
                UUID uuid = UUID.fromString(key);
                String path = "players." + key;
                accounts.put(uuid, new Account(data.getString(path + ".name", ""), data.getString(path + ".hash", ""),
                        data.getString(path + ".last-ip", ""), data.getString(path + ".type", "CRACKED"), data.getLong(path + ".last-auth", 0L)));
            } catch (IllegalArgumentException ignored) { }
        }
        ConfigurationSection banRoot = data.getConfigurationSection("ip-bans");
        if (banRoot != null) for (String ip : banRoot.getKeys(false))
            bans.put(ip, new BanState(banRoot.getLong(ip + ".until"), banRoot.getLong(ip + ".last-ban"), banRoot.getInt(ip + ".repeat", 0)));
    }

    private void saveData() {
        if (data == null) data = new YamlConfiguration();
        data.set("players", null);
        for (Map.Entry<UUID, Account> e : accounts.entrySet()) {
            String p = "players." + e.getKey(); Account a = e.getValue();
            data.set(p + ".name", a.name); data.set(p + ".hash", a.hash);
            data.set(p + ".last-ip", a.lastIp); data.set(p + ".type", a.type); data.set(p + ".last-auth", a.lastAuth);
        }
        data.set("ip-bans", null);
        for (Map.Entry<String, BanState> e : bans.entrySet()) {
            String p = "ip-bans." + e.getKey(); BanState b = e.getValue();
            data.set(p + ".until", b.until); data.set(p + ".last-ban", b.lastBan); data.set(p + ".repeat", b.repeat);
        }
        try { data.save(dataFile); } catch (IOException ex) { getLogger().severe("Could not save players.yml: " + ex.getMessage()); }
    }

    @EventHandler public void onJoin(PlayerJoinEvent event) {
        Player p = event.getPlayer();
        String ip = ip(p);
        joinTimes.put(p.getUniqueId(), System.currentTimeMillis());
        BanState ban = bans.get(ip);
        if (ban != null && ban.until > System.currentTimeMillis()) {
            long seconds = Math.max(1, (ban.until - System.currentTimeMillis()) / 1000);
            p.kick(message("banned").replace("%seconds%", String.valueOf(seconds)));
            return;
        }
        if (isBedrock(p) && getConfig().getBoolean("settings.allow-bedrock-bypass", true)) {
            authenticated.put(p.getUniqueId(), System.currentTimeMillis());
            p.sendMessage(message("bedrock"));
            return;
        }
        Account a = accounts.get(p.getUniqueId());
        if (a == null) a = findByNameIgnoreCase(p.getName());
        if (a != null && !a.name.equals(p.getName())) {
            p.kick(message("name-case").replace("%name%", a.name)); return;
        }
        if (a != null && a.lastIp.equals(ip) && System.currentTimeMillis()-a.lastAuth <= getConfig().getLong("settings.remember-login-minutes",5)*60_000L) {
            authenticated.put(p.getUniqueId(), System.currentTimeMillis());
            return;
        }
        if (a != null) returnLocations.put(p.getUniqueId(), p.getLocation().clone());
        teleportToAuth(p);
        hideFromOthers(p);
        p.sendMessage(a == null ? message("register") : message("login"));
    }

    @EventHandler public void onQuit(PlayerQuitEvent e) {
        Player p = e.getPlayer();
        if (authenticated.containsKey(p.getUniqueId())) {
            Account a = accounts.get(p.getUniqueId());
            if (a != null) { a.lastIp = ip(p); a.lastAuth = System.currentTimeMillis(); saveData(); }
        joinTimes.remove(p.getUniqueId());
        }
        authenticated.remove(p.getUniqueId()); attempts.remove(p.getUniqueId());
        showToOthers(p);
    }

    @EventHandler public void onMove(PlayerMoveEvent e) {
        if (isAuthed(e.getPlayer())) return;
        if (getConfig().getBoolean("settings.freeze-unauthenticated-players", true) && e.getTo() != null) {
            if (e.getFrom().getBlockX()!=e.getTo().getBlockX() || e.getFrom().getBlockY()!=e.getTo().getBlockY() || e.getFrom().getBlockZ()!=e.getTo().getBlockZ())
                e.setTo(e.getFrom());
        }
    }
    @EventHandler public void onChat(AsyncPlayerChatEvent e) { if (!isAuthed(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onCommand(PlayerCommandPreprocessEvent e) {
        if (isAuthed(e.getPlayer())) return;
        String cmd = e.getMessage().toLowerCase(Locale.ROOT).split(" ")[0];
        if (!cmd.equals("/login") && !cmd.equals("/l") && !cmd.equals("/register") && !cmd.equals("/reg")) e.setCancelled(true);
    }
    @EventHandler public void onInteract(PlayerInteractEvent e) { if (!isAuthed(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onDrop(PlayerDropItemEvent e) { if (!isAuthed(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onPickup(PlayerAttemptPickupItemEvent e) { if (!isAuthed(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onDamage(org.bukkit.event.entity.EntityDamageEvent e) { if (e.getEntity() instanceof Player p && !isAuthed(p)) e.setCancelled(true); }
    @EventHandler public void onTarget(org.bukkit.event.entity.EntityTargetEvent e) { if (e.getTarget() instanceof Player p && !isAuthed(p)) e.setCancelled(true); }

    @Override public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        String c = command.getName().toLowerCase(Locale.ROOT);
        if (c.equals("flaronauth")) {
            if (!sender.hasPermission("flaronauth.admin")) { sender.sendMessage("§cNo permission."); return true; }
            if (args.length > 0 && args[0].equalsIgnoreCase("reload")) { reloadConfig(); sender.sendMessage("§aFlaronAuth config reloaded."); return true; }
            if (args.length > 0 && args[0].equalsIgnoreCase("import") && args.length == 2) { importOld(new File(getDataFolder(), args[1])); sender.sendMessage("§aImport finished. Check console for details."); return true; }
            sender.sendMessage("§e/fa reload | /fa import <file.yml>"); return true;
        }
        if (!(sender instanceof Player p)) return true;
        UUID id = p.getUniqueId();
        if (c.equals("register")) {
            if (isAuthed(p)) return true;
            if (accounts.containsKey(id) || findByNameIgnoreCase(p.getName()) != null) { p.sendMessage(message("already-registered")); return true; }
            if (args.length != 2) { p.sendMessage("§c/register <password> <repeat password>"); return true; }
            if (args[0].length() <= getConfig().getInt("settings.min-password-length", 3)) { p.sendMessage(message("password-short").replace("%min%", String.valueOf(getConfig().getInt("settings.min-password-length", 3)))); return true; }
            if (!args[0].equals(args[1])) { p.sendMessage(message("password-mismatch")); return true; }
            if (countAccountsForIp(ip(p)) >= getConfig().getInt("settings.max-ip-registrations", 50)) { p.sendMessage(message("ip-limit")); return true; }
            accounts.put(id, new Account(p.getName(), hash(args[0]), ip(p), "CRACKED", System.currentTimeMillis()));
            authenticated.put(id, System.currentTimeMillis()); attempts.remove(id); saveData(); finishAuth(p, true); p.sendMessage(message("registered")); return true;
        }
        if (c.equals("login")) {
            if (isAuthed(p)) return true;
            Account a = accounts.get(id); if (a == null) a = findByNameIgnoreCase(p.getName());
            if (a == null) { p.sendMessage(message("not-registered")); return true; }
            if (!a.name.equals(p.getName())) { p.sendMessage(message("name-case").replace("%name%", a.name)); return true; }
            if (args.length != 1) { p.sendMessage("§c/login <password>"); return true; }
            if (!verify(args[0], a.hash)) {
                int n = attempts.merge(id, 1, Integer::sum); p.sendMessage(message("wrong-password").replace("%remaining%", String.valueOf(Math.max(0, 3 - n))));
                if (n >= getConfig().getInt("settings.attempts-before-ip-ban", 6)) banIp(ip(p));
                return true;
            }
            a.lastIp = ip(p); a.lastAuth = System.currentTimeMillis(); authenticated.put(id, System.currentTimeMillis()); attempts.remove(id); saveData(); finishAuth(p, false); p.sendMessage(message("logged-in")); return true;
        }
        if (c.equals("password")) {
            if (!isAuthed(p)) return true;
            if (args.length != 3 || !args[0].equalsIgnoreCase("changed")) { p.sendMessage("§c/password changed <old password> <new password>"); return true; }
            Account a = accounts.get(id);
            if (a == null || !verify(args[1], a.hash)) { p.sendMessage(message("wrong-password").replace("%remaining%", "")); return true; }
            if (args[2].length() <= getConfig().getInt("settings.min-password-length", 3)) { p.sendMessage(message("password-short")); return true; }
            a.hash = hash(args[2]); saveData(); p.sendMessage(message("password-changed")); return true;
        }
        return false;
    }

    private void finishAuth(Player p, boolean fresh) {
        joinTimes.remove(p.getUniqueId());
        showToOthers(p);
        if (fresh) teleport(p, "new-player-spawn");
        else { Location back = returnLocations.remove(p.getUniqueId()); if (back != null && back.getWorld() != null) p.teleport(back); }
    }
    private void tickUnauthenticated() {
        long now = System.currentTimeMillis();
        for (Player p : Bukkit.getOnlinePlayers()) if (!isAuthed(p) && !isBedrock(p)) {
            long joined = p.getFirstPlayed(); // fallback is not a session timer; use per-session timestamp below
            Long start = joinTimes.computeIfAbsent(p.getUniqueId(), k -> now);
            if (now - start >= getConfig().getLong("settings.login-timeout-seconds", 60) * 1000L) p.kick(message("timeout"));
        }
    }
    private final Map<UUID, Long> joinTimes = new ConcurrentHashMap<>();
    private boolean isAuthed(Player p) { return authenticated.containsKey(p.getUniqueId()); }
    private void teleportToAuth(Player p) { teleport(p, "auth"); }
    private void teleport(Player p, String key) {
        String base = "locations." + key; World w = Bukkit.getWorld(getConfig().getString(base + ".world", "world"));
        if (w == null) return;
        Location l = new Location(w, getConfig().getDouble(base+".x"), getConfig().getDouble(base+".y"), getConfig().getDouble(base+".z"), (float)getConfig().getDouble(base+".yaw"), (float)getConfig().getDouble(base+".pitch"));
        p.teleport(l);
    }
    private void hideFromOthers(Player p) { if (!getConfig().getBoolean("settings.hide-unauthenticated-players", true)) return; for (Player other : Bukkit.getOnlinePlayers()) if (!other.equals(p)) other.hidePlayer(this,p); }
    private void showToOthers(Player p) { for (Player other : Bukkit.getOnlinePlayers()) if (!other.equals(p)) other.showPlayer(this,p); }
    private boolean isBedrock(Player p) {
        try { Class<?> api = Class.forName("org.geysermc.floodgate.api.FloodgateApi"); Object instance = api.getMethod("getInstance").invoke(null); return (boolean) api.getMethod("isFloodgatePlayer", UUID.class).invoke(instance, p.getUniqueId()); }
        catch (Throwable ignored) { return false; }
    }
    private String ip(Player p) { return p.getAddress() == null ? "unknown" : p.getAddress().getAddress().getHostAddress(); }
    private String message(String key) { return ChatColor.translateAlternateColorCodes('&', getConfig().getString("messages."+key, "&c"+key)); }
    private int countAccountsForIp(String ip) { int n=0; for(Account a:accounts.values()) if(ip.equals(a.lastIp)) n++; return n; }
    private Account findByNameIgnoreCase(String name) { for(Account a:accounts.values()) if(a.name.equalsIgnoreCase(name)) return a; return null; }
    private void banIp(String ip) {
        long now=System.currentTimeMillis(); BanState b=bans.getOrDefault(ip,new BanState(0,0,0));
        boolean repeat = b.lastBan > 0 && now-b.lastBan <= getConfig().getLong("settings.repeat-ban-window-minutes",30)*60_000L;
        b.repeat = repeat ? b.repeat+1 : 0; b.lastBan=now;
        int mins = b.repeat > 0 ? getConfig().getInt("settings.repeat-ban-minutes",30) : getConfig().getInt("settings.first-ban-minutes",5);
        b.until=now+mins*60_000L; bans.put(ip,b); saveData();
        for(Player online:Bukkit.getOnlinePlayers()) if(ip.equals(ip(online))) online.kick(message("banned").replace("%seconds%",String.valueOf(mins*60)));
    }
    private String hash(String password) {
        try { byte[] salt=new byte[16]; new SecureRandom().nextBytes(salt); PBEKeySpec spec=new PBEKeySpec(password.toCharArray(),salt,210000,256); byte[] out=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); spec.clearPassword(); return "$pbkdf2$210000$"+Base64.getEncoder().encodeToString(salt)+"$"+Base64.getEncoder().encodeToString(out); }
        catch(Exception e){throw new IllegalStateException(e);}
    }
    private boolean verify(String password,String encoded) {
        if(encoded==null) return false;
        try {
            String[] parts=encoded.split("\\$"); if(parts.length!=5 || !parts[1].equals("pbkdf2")) return false;
            int rounds=Integer.parseInt(parts[2]); byte[] salt=Base64.getDecoder().decode(parts[3]); byte[] expected=Base64.getDecoder().decode(parts[4]);
            PBEKeySpec spec=new PBEKeySpec(password.toCharArray(),salt,rounds,expected.length*8); byte[] actual=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); spec.clearPassword();
            return MessageDigest.isEqual(expected,actual);
        } catch(Exception ignored) { return false; }
    }
    private void importOld(File file) {
        if(!file.exists()){getLogger().warning("Import file not found: "+file);return;}
        YamlConfiguration old=YamlConfiguration.loadConfiguration(file); ConfigurationSection root=old.getConfigurationSection("players"); if(root==null){getLogger().warning("No players section in import file.");return;}
        int imported=0, skipped=0;
        for(String key:root.getKeys(false)) try {
            String path="players."+key; String name=old.getString(path+".name",""); String hash=old.getString(path+".password","");
            if(name.isBlank()||hash.isBlank()){skipped++;continue;}
            UUID uuid=UUID.fromString(key); Account existing=accounts.get(uuid);
            if(existing==null && findByNameIgnoreCase(name)==null){accounts.put(uuid,new Account(name,hash,"","CRACKED",0L)); imported++;} else skipped++;
        }catch(Exception ex){skipped++;}
        saveData();getLogger().info("Import complete. Imported="+imported+", skipped="+skipped+". Source file was not modified.");
    }
    private static final class Account { String name, hash, lastIp, type; long lastAuth; Account(String n,String h,String ip,String t,long auth){name=n;hash=h;lastIp=ip;type=t;lastAuth=auth;} }
    private static final class BanState { long until,lastBan; int repeat; BanState(long u,long l,int r){until=u;lastBan=l;repeat=r;} }
                 }
