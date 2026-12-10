-- Adds policy middleware to Sandbox-owned client -> server remote handlers.
-- This module must load before Sandbox requires files that register remotes.
--
-- Supported registration paths:
--   * Events.SubscribeRemote (automatically intercepted in this package)
--   * Entity-class SubscribeRemote (migrate registrations to
--     Sandbox.RemoteMiddleware.SubscribeClassRemote)
--
-- Policies return:
--   false, reason -> deny this invocation; the original callback is skipped
--   true          -> allow this policy; later policies still run
--   nil           -> no opinion; later policies still run
-- Any other return value or an error is treated as a denial.

local STATE_VERSION = 1
local STATE_KEY = "__SANDBOX_REMOTE_MIDDLEWARE_STATE_V" .. STATE_VERSION

assert(type(Sandbox) == "table", "Sandbox must be initialized before RemoteMiddleware")
assert(type(Package.GetName) == "function", "Package.GetName is unavailable")

local owner_package = Package.GetName()
local state = rawget(_G, STATE_KEY)

if state ~= nil then
	-- Reuse the original engine functions and all live indexes. Never capture
	-- Events.SubscribeRemote again: it may already be our detour.
	assert(state.version == STATE_VERSION, "RemoteMiddleware state version mismatch")
	assert(state.owner_package == owner_package, "RemoteMiddleware state belongs to another package")
	assert(type(state.native_subscribe_remote) == "function", "RemoteMiddleware lost native SubscribeRemote")
	assert(type(state.native_unsubscribe_remote) == "function", "RemoteMiddleware lost native UnsubscribeRemote")
	assert(type(state.events) == "table", "RemoteMiddleware event registry is invalid")
	assert(type(state.class_remotes) == "table", "RemoteMiddleware class registry is invalid")
	assert(type(state.policies) == "table", "RemoteMiddleware policy registry is invalid")
	assert(type(state.policy_by_key) == "table", "RemoteMiddleware policy index is invalid")
	assert(state.api == nil or type(state.api) == "table", "RemoteMiddleware API table is invalid")
else
	-- Capture native functions exactly once per Lua VM / Sandbox package.
	local native_subscribe_remote = Events.SubscribeRemote
	local native_unsubscribe_remote = Events.UnsubscribeRemote

	assert(type(native_subscribe_remote) == "function", "Events.SubscribeRemote is unavailable")
	assert(type(native_unsubscribe_remote) == "function", "Events.UnsubscribeRemote is unavailable")

	state = {
		version = STATE_VERSION,
		owner_package = owner_package,
		native_subscribe_remote = native_subscribe_remote,
		native_unsubscribe_remote = native_unsubscribe_remote,
		events = {},
		class_remotes = {},
		policies = {},
		policy_by_key = {},
		loaded_packages = {
			[owner_package] = true,
		},
		next_registration_id = 0,
		next_policy_sequence = 0,
		enabled = true,
		lifecycle_hooks_installed = false,
	}

	rawset(_G, STATE_KEY, state)
end

local native_subscribe_remote = state.native_subscribe_remote
local native_unsubscribe_remote = state.native_unsubscribe_remote
local RemoteMiddleware = state.api or {}
state.api = RemoteMiddleware

---@class Sandbox.RemoteMiddlewareContext
---@field transport string "events" or "entity_class"
---@field event_name string Client-to-server remote event name
---@field package_name string Package that registered the original Sandbox handler
---@field entity_class table? Entity class for class remotes
---@field remote_entity Entity? Remote entity instance for class remotes

---@alias Sandbox.RemoteMiddlewarePolicy fun(context: Sandbox.RemoteMiddlewareContext, player: Player, ...: any): (boolean?, string?)

local function error_traceback(err)
	local message = tostring(err)
	if debug and type(debug.traceback) == "function" then
		return debug.traceback(message, 2)
	end
	return message
end

local function make_policy_key(owner, id)
	return owner .. "\0" .. id
end

local function sort_policies(list)
	table.sort(list, function(a, b)
		if a.priority ~= b.priority then
			return a.priority > b.priority
		end
		return a.sequence < b.sequence
	end)
end

local function add_registration_index(registry, record)
	local event_state = registry[record.event_name]
	if not event_state then
		event_state = {
			registrations = {},
			by_callback = {},
			by_wrapper = {},
		}
		registry[record.event_name] = event_state
	end

	event_state.registrations[#event_state.registrations + 1] = record
	event_state.by_wrapper[record.wrapper] = record

	local records = event_state.by_callback[record.callback]
	if not records then
		records = {}
		event_state.by_callback[record.callback] = records
	end
	records[#records + 1] = record
end

local function remove_registration_index(registry, record)
	local event_state = registry[record.event_name]
	if not event_state then
		return
	end

	for i = #event_state.registrations, 1, -1 do
		if event_state.registrations[i] == record then
			table.remove(event_state.registrations, i)
			break
		end
	end

	event_state.by_wrapper[record.wrapper] = nil

	local records = event_state.by_callback[record.callback]
	if records then
		for i = #records, 1, -1 do
			if records[i] == record then
				table.remove(records, i)
				break
			end
		end
		if #records == 0 then
			event_state.by_callback[record.callback] = nil
		end
	end

	if #event_state.registrations == 0 then
		registry[record.event_name] = nil
	end
end

local function get_registration(registry, event_name, callback)
	local event_state = registry[event_name]
	if not event_state then
		return nil
	end

	local record = event_state.by_wrapper[callback]
	if record and record.active then
		return record
	end

	local records = event_state.by_callback[callback]
	if records then
		-- A callback can be registered more than once. The native API exposes
		-- callback identity rather than a unique subscription token, so removal
		-- is deterministic FIFO (oldest still-active registration first).
		for i = 1, #records do
			if records[i].active then
				return records[i]
			end
		end
	end

	return nil
end

local function make_context(record, args)
	local context = {
		transport = record.transport,
		event_name = record.event_name,
		package_name = record.package_name,
		entity_class = record.entity_class,
		remote_entity = nil,
	}

	local player_index = 1
	if record.transport == "entity_class" then
		-- Sandbox class remote callbacks are colon methods: the first callback
		-- argument is the remote entity instance, followed by the sender Player.
		context.remote_entity = args[1]
		player_index = 2
	end

	return context, args[player_index], player_index
end

local function can_dispatch(record, ...)
	if not state.enabled then
		return true
	end

	local args = table.pack(...)
	local _, player, player_index = make_context(record, args)
	local policy_snapshot = state.policies

	for i = 1, #policy_snapshot do
		local policy = policy_snapshot[i]
		-- Give each policy its own context so one extension cannot mutate the
		-- metadata observed by later policies in this dispatch.
		local context = make_context(record, args)
		local ok, decision, reason = xpcall(function()
			return policy.callback(
				context,
				player,
				table.unpack(args, player_index + 1, args.n)
			)
		end, error_traceback)

		if not ok then
			if not policy.error_logged then
				policy.error_logged = true
				Console.Error(string.format(
					"[Sandbox.RemoteMiddleware] Policy '%s' (owner '%s') failed for '%s': %s",
					policy.id,
					policy.owner,
					record.event_name,
					tostring(decision)
				))
			end
			return false
		end

		if decision == false then
			if reason ~= nil then
				Console.Debug(string.format(
					"[Sandbox.RemoteMiddleware] Policy '%s' denied '%s': %s",
					policy.id,
					record.event_name,
					tostring(reason)
				))
			end
			return false
		elseif decision ~= nil and decision ~= true then
			if not policy.invalid_return_logged then
				policy.invalid_return_logged = true
				Console.Warn(string.format(
					"[Sandbox.RemoteMiddleware] Policy '%s' returned an unsupported value for '%s'; denying.",
					policy.id,
					record.event_name
				))
			end
			return false
		end
	end

	return true
end

local function invoke_record(record, ...)
	if not record.active then
		return nil
	end

	if not can_dispatch(record, ...) then
		return nil
	end

	-- Preserve the original argument list, return values, and error behavior.
	return record.callback(...)
end

-- Existing native wrappers call this indirection, so hot-reloading this module
-- refreshes dispatch behavior without re-registering native remote handlers.
state.invoke_record = invoke_record

----------------------------------------------------------------------
-- Global Events remote registration detours
----------------------------------------------------------------------

local function subscribe_remote_impl(event_name, callback)
	if type(event_name) ~= "string" or type(callback) ~= "function" then
		return native_subscribe_remote(event_name, callback)
	end

	state.next_registration_id = state.next_registration_id + 1

	local record = {
		id = state.next_registration_id,
		transport = "events",
		event_name = event_name,
		package_name = owner_package,
		callback = callback,
		active = true,
	}

	record.wrapper = function(...)
		return state.invoke_record(record, ...)
	end

	add_registration_index(state.events, record)

	local ok, result = pcall(native_subscribe_remote, event_name, record.wrapper)
	if not ok then
		record.active = false
		remove_registration_index(state.events, record)
		error(result, 0)
	end

	-- SubscribeRemote documents returning the subscribed callback. Return the
	-- caller's callback so existing code can pass it back to UnsubscribeRemote.
	return callback
end

local function unsubscribe_remote_impl(event_name, callback)
	if type(event_name) ~= "string" then
		return native_unsubscribe_remote(event_name, callback)
	end

	if callback == nil then
		-- Native semantics: remove every remote listener for this event in the
		-- current package. This detour is installed in the Sandbox package.
		local result = native_unsubscribe_remote(event_name)
		local event_state = state.events[event_name]
		if event_state then
			for i = 1, #event_state.registrations do
				event_state.registrations[i].active = false
			end
			state.events[event_name] = nil
		end
		return result
	end

	if type(callback) ~= "function" then
		return native_unsubscribe_remote(event_name, callback)
	end

	local record = get_registration(state.events, event_name, callback)
	if not record then
		return native_unsubscribe_remote(event_name, callback)
	end

	local result = native_unsubscribe_remote(event_name, record.wrapper)
	record.active = false
	remove_registration_index(state.events, record)
	return result
end

----------------------------------------------------------------------
-- Entity-class remote registration helper
----------------------------------------------------------------------

---@param entity_class table Entity class that owns the remote callback
---@param event_name string Remote event name
---@param callback function Original class remote callback (colon-method signature)
---@return function original_callback
function RemoteMiddleware.SubscribeClassRemote(entity_class, event_name, callback)
	assert(type(entity_class) == "table", "entity_class must be a class table")
	assert(type(event_name) == "string", "event_name must be a string")
	assert(type(callback) == "function", "callback must be a function")
	assert(type(entity_class.SubscribeRemote) == "function", "class does not expose SubscribeRemote")

	state.next_registration_id = state.next_registration_id + 1

	local record = {
		id = state.next_registration_id,
		transport = "entity_class",
		event_name = event_name,
		package_name = owner_package,
		entity_class = entity_class,
		callback = callback,
		active = true,
	}

	record.wrapper = function(...)
		return state.invoke_record(record, ...)
	end

	-- The class's documented static SubscribeRemote is the registration API.
	-- Sandbox owns this registration; package unload cleans it up as usual.
	entity_class.SubscribeRemote(event_name, record.wrapper)
	state.class_remotes[#state.class_remotes + 1] = record

	return callback
end

----------------------------------------------------------------------
-- Public policy API
----------------------------------------------------------------------

--- Registers or replaces a middleware policy.
--- Policy callback: function(context, player, ...): boolean?, reason?
--- false denies; true/nil continue to the next policy.
---@param owner string Package name that owns this policy (pass `Package.GetName()` from the caller)
---@param id string Unique policy identifier within owner
---@param callback Sandbox.RemoteMiddlewarePolicy Middleware callback
---@param priority? number Higher priority runs first (default 0)
---@return boolean success
---@return string? error_message
function RemoteMiddleware.AddPolicy(owner, id, callback, priority)
	if type(owner) ~= "string" or owner == "" then
		return false, "owner must be a non-empty package name"
	end
	if type(id) ~= "string" or id == "" then
		return false, "id must be a non-empty string"
	end
	if type(callback) ~= "function" then
		return false, "callback must be a function"
	end
	if priority == nil then
		priority = 0
	end
	if type(priority) ~= "number" or priority ~= priority then
		return false, "priority must be a number"
	end

	local key = make_policy_key(owner, id)
	local replacement = {}
	for i = 1, #state.policies do
		local existing = state.policies[i]
		if existing.key ~= key then
			replacement[#replacement + 1] = existing
		end
	end

	state.next_policy_sequence = state.next_policy_sequence + 1
	local policy = {
		key = key,
		owner = owner,
		id = id,
		callback = callback,
		priority = priority,
		sequence = state.next_policy_sequence,
		error_logged = false,
		invalid_return_logged = false,
	}

	replacement[#replacement + 1] = policy
	sort_policies(replacement)
	state.policies = replacement
	state.policy_by_key[key] = policy

	return true
end

--- Removes a policy by owner and id.
---@param owner string Package name
---@param id string Policy identifier
---@return boolean removed
function RemoteMiddleware.RemovePolicy(owner, id)
	if type(owner) ~= "string" or type(id) ~= "string" then
		return false
	end

	local key = make_policy_key(owner, id)
	if not state.policy_by_key[key] then
		return false
	end

	local replacement = {}
	for i = 1, #state.policies do
		local policy = state.policies[i]
		if policy.key ~= key then
			replacement[#replacement + 1] = policy
		end
	end

	state.policies = replacement
	state.policy_by_key[key] = nil
	return true
end

--- Removes every policy owned by a package.
---@param owner string Package name
---@return integer removed_count
function RemoteMiddleware.RemovePoliciesByOwner(owner)
	if type(owner) ~= "string" then
		return 0
	end

	local replacement = {}
	local removed_count = 0
	for i = 1, #state.policies do
		local policy = state.policies[i]
		if policy.owner == owner then
			state.policy_by_key[policy.key] = nil
			removed_count = removed_count + 1
		else
			replacement[#replacement + 1] = policy
		end
	end

	state.policies = replacement
	return removed_count
end

--- Returns a snapshot of registered remote handlers (callbacks are not exposed).
---@return table[]
function RemoteMiddleware.GetRegistrations()
	local result = {}

	for _, event_state in pairs(state.events) do
		for i = 1, #event_state.registrations do
			local record = event_state.registrations[i]
			if record.active then
				result[#result + 1] = {
					id = record.id,
					transport = record.transport,
					event_name = record.event_name,
					package_name = record.package_name,
				}
			end
		end
	end

	for i = 1, #state.class_remotes do
		local record = state.class_remotes[i]
		if record.active then
			result[#result + 1] = {
				id = record.id,
				transport = record.transport,
				event_name = record.event_name,
				package_name = record.package_name,
				entity_class = record.entity_class,
			}
		end
	end

	table.sort(result, function(a, b)
		return a.id < b.id
	end)

	return result
end

--- Returns a snapshot of active policies.
---@return table[]
function RemoteMiddleware.GetPolicies()
	local result = {}
	for i = 1, #state.policies do
		local policy = state.policies[i]
		result[#result + 1] = {
			owner = policy.owner,
			id = policy.id,
			priority = policy.priority,
		}
	end
	return result
end

--- Returns the package names observed through `Server.PackageLoad`.
---@return string[]
function RemoteMiddleware.GetLoadedPackages()
	local result = {}
	for package_name in pairs(state.loaded_packages) do
		result[#result + 1] = package_name
	end
	table.sort(result)
	return result
end

---@return table
function RemoteMiddleware.GetStats()
	local event_count = 0
	for _, event_state in pairs(state.events) do
		event_count = event_count + #event_state.registrations
	end

	local class_count = 0
	for i = 1, #state.class_remotes do
		if state.class_remotes[i].active then
			class_count = class_count + 1
		end
	end

	return {
		enabled = true,
		events_subscriptions = event_count,
		class_subscriptions = class_count,
		policies = #state.policies,
	}
end

----------------------------------------------------------------------
-- Package lifecycle and hot-reload handling
----------------------------------------------------------------------

local function on_sandbox_unload()
	-- Mark wrappers inactive before dropping indexes. This also makes any
	-- in-flight/stale native wrapper harmless during package teardown.
	for _, event_state in pairs(state.events) do
		for i = 1, #event_state.registrations do
			event_state.registrations[i].active = false
		end
	end
	for i = 1, #state.class_remotes do
		state.class_remotes[i].active = false
	end

	-- Nanos World owns native subscription teardown for this package.
	state.events = {}
	state.class_remotes = {}
	state.lifecycle_hooks_installed = false
end

local function on_package_load(package_name)
	state.loaded_packages[package_name] = true
end

local function on_package_unload(package_name)
	state.loaded_packages[package_name] = nil
	RemoteMiddleware.RemovePoliciesByOwner(package_name)
end

state.on_sandbox_unload = on_sandbox_unload
state.on_package_load = on_package_load
state.on_package_unload = on_package_unload

state.install_lifecycle_hooks = function()
	if state.lifecycle_hooks_installed then
		return
	end

	Package.Subscribe("Unload", state.on_sandbox_unload)
	Server.Subscribe("PackageLoad", state.on_package_load)
	Server.Subscribe("PackageUnload", state.on_package_unload)
	state.lifecycle_hooks_installed = true
end

-- Store persistent state before publishing the detours. If this file is run
-- twice in the same VM, the sentinel branch above reuses these exact natives.
-- Keep the exported API table stable across hot reloads, while refreshing its
-- methods to the current source implementation.
state.api = RemoteMiddleware
state.subscribe_remote_impl = subscribe_remote_impl
state.unsubscribe_remote_impl = unsubscribe_remote_impl

-- Create stable detour closures once. Their implementations are replaceable,
-- so hot-reloading this file updates behavior without changing native identity
-- or recursively wrapping a previously installed detour.
if state.subscribe_remote_detour == nil then
	state.subscribe_remote_detour = function(...)
		return state.subscribe_remote_impl(...)
	end
else
	assert(type(state.subscribe_remote_detour) == "function", "RemoteMiddleware SubscribeRemote detour is invalid")
end

if state.unsubscribe_remote_detour == nil then
	state.unsubscribe_remote_detour = function(...)
		return state.unsubscribe_remote_impl(...)
	end
else
	assert(type(state.unsubscribe_remote_detour) == "function", "RemoteMiddleware UnsubscribeRemote detour is invalid")
end

rawset(_G, STATE_KEY, state)

Events.SubscribeRemote = state.subscribe_remote_detour
Events.UnsubscribeRemote = state.unsubscribe_remote_detour

Sandbox.RemoteMiddleware = RemoteMiddleware
Package.Export("SandboxRemoteMiddleware", RemoteMiddleware)

state.install_lifecycle_hooks()

Console.Log("[Sandbox.RemoteMiddleware] Installed remote policy middleware.")
